"""Verified local exports.

Two kinds of export are offered and kept strictly apart:

* **Metadata exports** (JSON, CSV, endpoint TXT) contain protocol, endpoint, status,
  verification level, latency and score. They never contain share links, UUIDs,
  passwords or secrets, and are safe to share.
* **Configuration exports** (share-link TXT, Base64 subscription, one file per protocol)
  contain the full share links, *including credentials*. They are only written when the
  caller passes ``include_credentials=True`` (the UI asks for explicit confirmation).

Every file is written atomically and then re-read and checked (record count, structure,
and - for configuration exports - that every line still parses) before the export is
reported as successful. Nothing is uploaded anywhere.
"""

from __future__ import annotations

import base64
import binascii
import csv
import io
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from proxyhunter.core.exceptions import ProxyHunterError
from proxyhunter.core.models import ProxyStatus, ValidationLevel
from proxyhunter.core.publisher import atomic_write
from proxyhunter.core.utils import isoformat, utcnow
from proxyhunter.database.repository import ProxyView
from proxyhunter.protocols.registry import ProtocolRegistry

MAX_EXPORT_ITEMS = 200_000
SHARE_LINK_PATTERN = re.compile(r"(?i)\b(?:vmess|vless|trojan|ss|ssr|socks5?|tg|hysteria2?|tuic)://")
METADATA_FIELDS = (
    "protocol",
    "host",
    "port",
    "status",
    "validation_level",
    "latency_ms",
    "score",
    "quality",
    "last_checked_at",
    "last_success_at",
    "network",
    "security",
    "telegram",
    "sources",
)


class ExportFormat(StrEnum):
    METADATA_JSON = "metadata-json"
    METADATA_CSV = "metadata-csv"
    ENDPOINTS_TXT = "endpoints-txt"
    SHARE_LINKS_TXT = "share-links-txt"
    SUBSCRIPTION_BASE64 = "subscription-base64"
    PER_PROTOCOL = "per-protocol"

    @property
    def contains_credentials(self) -> bool:
        return self in CREDENTIAL_FORMATS

    @property
    def label(self) -> str:
        return FORMAT_LABELS[self]

    @property
    def description(self) -> str:
        return FORMAT_DESCRIPTIONS[self]


CREDENTIAL_FORMATS = frozenset(
    {ExportFormat.SHARE_LINKS_TXT, ExportFormat.SUBSCRIPTION_BASE64, ExportFormat.PER_PROTOCOL}
)
FORMAT_LABELS = {
    ExportFormat.METADATA_JSON: "Metadata (JSON)",
    ExportFormat.METADATA_CSV: "Metadata (CSV)",
    ExportFormat.ENDPOINTS_TXT: "Endpoint list (TXT)",
    ExportFormat.SHARE_LINKS_TXT: "Share links (TXT) - contains credentials",
    ExportFormat.SUBSCRIPTION_BASE64: "Base64 subscription - contains credentials",
    ExportFormat.PER_PROTOCOL: "One share-link file per protocol - contains credentials",
}
FORMAT_DESCRIPTIONS = {
    ExportFormat.METADATA_JSON: (
        "Protocol, endpoint, status, verification level, latency, score and timestamps. "
        "No share links or credentials."
    ),
    ExportFormat.METADATA_CSV: (
        "The same metadata as the JSON export, as a spreadsheet-friendly CSV file. "
        "No share links or credentials."
    ),
    ExportFormat.ENDPOINTS_TXT: "One 'protocol host:port' line per configuration. No credentials.",
    ExportFormat.SHARE_LINKS_TXT: (
        "One full share link per line, ready to import into a client. Links include UUIDs, "
        "passwords or secrets - keep the file private."
    ),
    ExportFormat.SUBSCRIPTION_BASE64: (
        "The share links as a Base64 subscription document accepted by V2Ray-style clients. "
        "Includes credentials - keep the file private."
    ),
    ExportFormat.PER_PROTOCOL: (
        "A folder with one share-link file per protocol (vless.txt, vmess.txt, ...). "
        "Includes credentials - keep the files private."
    ),
}
EXTENSIONS = {
    ExportFormat.METADATA_JSON: ".json",
    ExportFormat.METADATA_CSV: ".csv",
    ExportFormat.ENDPOINTS_TXT: ".txt",
    ExportFormat.SHARE_LINKS_TXT: ".txt",
    ExportFormat.SUBSCRIPTION_BASE64: ".txt",
    ExportFormat.PER_PROTOCOL: "",
}


class ExportError(ProxyHunterError):
    """The export could not be written or failed verification (message is user-facing)."""


@dataclass(slots=True)
class ExportResult:
    format: ExportFormat
    paths: list[Path] = field(default_factory=list)
    items: int = 0
    skipped: int = 0
    verified: bool = False


def public_status(view: ProxyView) -> str:
    """Status shown to users: only end-to-end protocol evidence counts as ``verified``."""
    if view.status is ProxyStatus.WORKING:
        return "verified" if view.validation_level == ValidationLevel.PROTOCOL.value else "reachable"
    return view.status.value


def status_label(view: ProxyView) -> str:
    status = public_status(view)
    if status == "verified":
        return "Verified (end-to-end)"
    if status == "reachable":
        level = (view.validation_level or "partial").upper()
        return f"Reachable ({level} only)"
    return status.capitalize()


def _iso(value: datetime | None) -> str | None:
    return isoformat(value) if value is not None else None


def metadata_row(view: ProxyView) -> dict[str, Any]:
    """Credential-free description of a stored configuration."""
    return {
        "protocol": view.protocol.value,
        "host": view.host,
        "port": view.port,
        "status": public_status(view),
        "validation_level": view.validation_level or ValidationLevel.NONE.value,
        "latency_ms": round(view.latency_ms, 1) if view.latency_ms is not None else None,
        "score": round(view.quality_score, 1),
        "quality": view.quality_category.value,
        "last_checked_at": _iso(view.last_checked_at),
        "last_success_at": _iso(view.last_success_at),
        "network": view.network,
        "security": view.security,
        "telegram": bool(view.is_telegram),
        "sources": sorted(source.name for source in view.sources if not source.private),
    }


def default_filename(fmt: ExportFormat, now: datetime | None = None) -> str:
    stamp = (now or utcnow()).strftime("%Y%m%d-%H%M%S")
    return f"proxyhunter-{fmt.value}-{stamp}{EXTENSIONS[fmt]}"


class Exporter:
    """Writes and verifies exports of stored configurations."""

    def __init__(self, registry: ProtocolRegistry) -> None:
        self.registry = registry

    def export(
        self,
        views: Sequence[ProxyView],
        fmt: ExportFormat,
        destination: Path,
        *,
        include_credentials: bool = False,
        description: str = "",
    ) -> ExportResult:
        """Write ``views`` to ``destination`` (a file, or a folder for per-protocol exports)."""
        if fmt.contains_credentials and not include_credentials:
            raise ExportError(
                "This format contains credentials. Confirm that you want to export share links."
            )
        if len(views) > MAX_EXPORT_ITEMS:
            raise ExportError(f"Exports are limited to {MAX_EXPORT_ITEMS} configurations.")
        if not views:
            raise ExportError("There is nothing to export for the selected filter.")
        try:
            if fmt is ExportFormat.METADATA_JSON:
                return self._metadata_json(views, destination, description)
            if fmt is ExportFormat.METADATA_CSV:
                return self._metadata_csv(views, destination)
            if fmt is ExportFormat.ENDPOINTS_TXT:
                return self._endpoints(views, destination)
            if fmt is ExportFormat.SHARE_LINKS_TXT:
                return self._share_links(views, destination)
            if fmt is ExportFormat.SUBSCRIPTION_BASE64:
                return self._subscription(views, destination)
            return self._per_protocol(views, destination)
        except OSError as exc:
            raise ExportError(f"Could not write the export: {exc.strerror or type(exc).__name__}") from exc

    # ------------------------------------------------------------------ metadata

    @staticmethod
    def _assert_no_share_links(content: str) -> None:
        if SHARE_LINK_PATTERN.search(content):
            raise ExportError("Verification failed: a metadata export must not contain share links.")

    def _metadata_json(self, views: Sequence[ProxyView], path: Path, description: str) -> ExportResult:
        rows = [metadata_row(view) for view in views]
        document = {
            "generator": "ProxyHunter Desktop",
            "generated_at": isoformat(utcnow()),
            "selection": description,
            "notice": (
                "Public proxies are untrusted. 'verified' means an end-to-end request through the "
                "proxy succeeded at last_checked_at; it says nothing about privacy or safety."
            ),
            "count": len(rows),
            "items": rows,
        }
        content = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
        self._assert_no_share_links(content)
        atomic_write(path, content)
        loaded = json.loads(path.read_text(encoding="utf-8"))
        items = loaded.get("items")
        if (
            not isinstance(items, list)
            or len(items) != len(rows)
            or loaded.get("count") != len(rows)
            or any(set(item) != set(METADATA_FIELDS) for item in items)
        ):
            raise ExportError("Verification failed: the JSON export does not match the selection.")
        return ExportResult(ExportFormat.METADATA_JSON, [path], len(rows), 0, True)

    def _metadata_csv(self, views: Sequence[ProxyView], path: Path) -> ExportResult:
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=list(METADATA_FIELDS), lineterminator="\n")
        writer.writeheader()
        for view in views:
            row = metadata_row(view)
            row["sources"] = ";".join(row["sources"])
            for key, value in row.items():
                # Neutralise spreadsheet formulas (CSV injection) in text cells.
                if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
                    row[key] = "'" + value
            writer.writerow(row)
        content = buffer.getvalue()
        self._assert_no_share_links(content)
        atomic_write(path, content)
        with path.open(encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            header = reader.fieldnames
            count = sum(1 for _ in reader)
        if header != list(METADATA_FIELDS) or count != len(views):
            raise ExportError("Verification failed: the CSV export does not match the selection.")
        return ExportResult(ExportFormat.METADATA_CSV, [path], count, 0, True)

    def _endpoints(self, views: Sequence[ProxyView], path: Path) -> ExportResult:
        lines = []
        for view in views:
            host = f"[{view.host}]" if ":" in view.host else view.host
            lines.append(f"{view.protocol.value} {host}:{view.port}")
        content = "\n".join(lines) + "\n"
        self._assert_no_share_links(content)
        atomic_write(path, content)
        written = [line for line in path.read_text(encoding="utf-8").splitlines() if line]
        if written != lines:
            raise ExportError("Verification failed: the endpoint list does not match the selection.")
        return ExportResult(ExportFormat.ENDPOINTS_TXT, [path], len(lines), 0, True)

    # ------------------------------------------------------------ share links

    def _valid_links(self, views: Sequence[ProxyView]) -> tuple[list[tuple[str, str]], int]:
        """``(protocol, link)`` pairs for every share link that still parses."""
        links: list[tuple[str, str]] = []
        skipped = 0
        for view in views:
            link = view.uri.strip()
            if not link or "\n" in link or "\r" in link:
                skipped += 1
                continue
            try:
                self.registry.parse(link)
            except ProxyHunterError:
                skipped += 1
                continue
            links.append((view.protocol.value, link))
        if not links:
            raise ExportError("None of the selected configurations has a valid share link.")
        return links, skipped

    def _verify_links_file(self, path: Path, expected: list[str]) -> None:
        written = [line for line in path.read_text(encoding="utf-8").splitlines() if line]
        if written != expected:
            raise ExportError(f"Verification failed: {path.name} does not match the selection.")
        for line in written:
            try:
                self.registry.parse(line)
            except ProxyHunterError:
                raise ExportError(f"Verification failed: {path.name} contains an invalid link.") from None

    def _share_links(self, views: Sequence[ProxyView], path: Path) -> ExportResult:
        pairs, skipped = self._valid_links(views)
        links = [link for _protocol, link in pairs]
        atomic_write(path, "\n".join(links) + "\n")
        self._verify_links_file(path, links)
        return ExportResult(ExportFormat.SHARE_LINKS_TXT, [path], len(links), skipped, True)

    def _subscription(self, views: Sequence[ProxyView], path: Path) -> ExportResult:
        pairs, skipped = self._valid_links(views)
        links = [link for _protocol, link in pairs]
        encoded = base64.b64encode("\n".join(links).encode("utf-8")).decode("ascii")
        atomic_write(path, encoded + "\n")
        try:
            decoded = base64.b64decode(path.read_text(encoding="ascii").strip(), validate=True)
        except (binascii.Error, UnicodeDecodeError, ValueError):
            raise ExportError("Verification failed: the subscription is not valid Base64.") from None
        if decoded.decode("utf-8").split("\n") != links:
            raise ExportError("Verification failed: the subscription does not match the selection.")
        return ExportResult(ExportFormat.SUBSCRIPTION_BASE64, [path], len(links), skipped, True)

    def _per_protocol(self, views: Sequence[ProxyView], directory: Path) -> ExportResult:
        pairs, skipped = self._valid_links(views)
        grouped: dict[str, list[str]] = {}
        for protocol, link in pairs:
            grouped.setdefault(protocol, []).append(link)
        directory.mkdir(parents=True, exist_ok=True)
        paths: list[Path] = []
        for protocol in sorted(grouped):
            if not re.fullmatch(r"[a-z0-9]+", protocol):  # protocol values are an internal enum
                raise ExportError("Unexpected protocol name.")
            target = directory / f"{protocol}.txt"
            atomic_write(target, "\n".join(grouped[protocol]) + "\n")
            self._verify_links_file(target, grouped[protocol])
            paths.append(target)
        return ExportResult(ExportFormat.PER_PROTOCOL, paths, len(pairs), skipped, True)
