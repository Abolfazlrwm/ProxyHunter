"""Generation of the published result files.

Publication policy (see ``publishing`` settings):

* Configurations that failed validation (invalid, offline, expired, untestable)
  are **never** published.
* ``working-configs.txt``, the protocol files, ``subscription.txt`` and
  ``telegram-proxies.txt`` only contain configurations whose latest test succeeded
  within ``max_age_hours`` and whose score is at least ``min_quality_score``.
* ``all-configs.txt`` additionally contains configurations that passed structural
  and policy validation but have not been connectivity-tested yet (when
  ``include_untested_in_all`` is enabled).
* Configurations seen only in excluded or (optionally) untrusted sources are skipped.
* Files are written atomically (temporary file + rename).
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from proxyhunter import __version__
from proxyhunter.core.config import Settings
from proxyhunter.core.exceptions import ProxyHunterError, PublishValidationError
from proxyhunter.core.logging import StructuredLogger, get_logger
from proxyhunter.core.models import Protocol, ProxyStatus, ValidationLevel
from proxyhunter.core.redaction import describe_exception
from proxyhunter.core.stats import StatisticsService
from proxyhunter.core.utils import b64encode_text, ensure_utc, isoformat, sanitize_text, utcnow
from proxyhunter.database.repository import ProxyRepository, ProxyView, SourcePolicy
from proxyhunter.protocols.registry import ProtocolRegistry
from proxyhunter.telegram_proxy.links import build_telegram_link

PROTOCOL_LABELS = {
    Protocol.VMESS: "VMess",
    Protocol.VLESS: "VLESS",
    Protocol.TROJAN: "Trojan",
    Protocol.SHADOWSOCKS: "Shadowsocks",
    Protocol.SOCKS5: "SOCKS5",
    Protocol.HTTP: "HTTP",
    Protocol.HTTPS: "HTTPS",
    Protocol.MTPROTO: "MTProto",
}
PROTOCOL_FILES: dict[str, tuple[Protocol, ...]] = {
    "vmess.txt": (Protocol.VMESS,),
    "vless.txt": (Protocol.VLESS,),
    "trojan.txt": (Protocol.TROJAN,),
    "shadowsocks.txt": (Protocol.SHADOWSOCKS,),
    "socks5.txt": (Protocol.SOCKS5,),
    "http.txt": (Protocol.HTTP, Protocol.HTTPS),
}


class _SafeFormat(dict[str, str]):
    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


MANIFEST_NAME = "manifest.json"
NOTICE = (
    "Public proxies are untrusted: their operators can monitor or modify traffic that is not "
    "end-to-end encrypted. A working status only means a test request was relayed; it says "
    "nothing about privacy, anonymity or security."
)


@dataclass(slots=True)
class RenderedOutput:
    """In-memory content of every output file, validated before anything is written."""

    generated_at: datetime
    lists: dict[str, list[str]] = field(default_factory=dict)
    expected_protocols: dict[str, set[Protocol]] = field(default_factory=dict)
    subscription: list[str] = field(default_factory=list)
    documents: dict[str, Any] = field(default_factory=dict)
    sources: set[str] = field(default_factory=set)
    counts: dict[str, int] = field(default_factory=dict)


@dataclass(slots=True)
class PublishReport:
    """Files written and the number of entries in each."""

    output_dir: Path
    files: dict[str, int] = field(default_factory=dict)
    generated_at: datetime = field(default_factory=utcnow)


def atomic_write(path: Path, content: str) -> None:
    """Write ``content`` to ``path`` atomically (UTF-8, LF line endings)."""
    write_files(path.parent, {path.name: content.encode("utf-8")})


def write_files(directory: Path, files: dict[str, bytes]) -> None:
    """Publish a set of files all-or-nothing as far as the file system allows.

    Every file is first written and flushed to disk as a temporary file next to its
    target. Only when all of them were staged successfully are they moved into place
    (``os.replace`` is atomic per file), in the given order - callers put
    ``manifest.json`` last so it never describes files that were not written. If staging
    fails (disk full, permissions, I/O error) the temporary files are removed and every
    existing output stays untouched.

    A failure while moving the staged files into place (rare: the renames stay within one
    directory; on Windows a reader holding a file open can block it) leaves no temporary
    files behind but can leave a mix of new and previous files. ``manifest.json`` is then
    still the previous one, so consumers that check the published SHA-256 sums notice the
    mismatch, and the next successful publish repairs the directory.
    """
    directory.mkdir(parents=True, exist_ok=True)
    staged: list[tuple[str, Path]] = []
    try:
        for name, data in files.items():
            fd, temp_name = tempfile.mkstemp(prefix=f".{name}.", suffix=".tmp", dir=directory)
            staged.append((temp_name, directory / name))
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        for temp_name, target in staged:
            os.replace(temp_name, target)
    except BaseException:
        for temp_name, _target in staged:
            Path(temp_name).unlink(missing_ok=True)  # already renamed ones are gone
        raise
    if hasattr(os, "O_DIRECTORY"):  # persist the renames (POSIX)
        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)


class Publisher:
    """Renders and writes all output files."""

    def __init__(
        self,
        settings: Settings,
        repository: ProxyRepository,
        registry: ProtocolRegistry,
        *,
        logger: StructuredLogger | None = None,
    ) -> None:
        self.settings = settings
        self.policy = settings.publishing
        self.repository = repository
        self.registry = registry
        self.log = logger or get_logger(__name__)
        self.source_policy = SourcePolicy(
            excluded=tuple(self.policy.excluded_sources),
            exclude_untrusted=self.policy.exclude_untrusted_sources,
        )

    # ----------------------------------------------------------------- policy

    def source_allowed(self, view: ProxyView) -> bool:
        """At least one source listing ``view`` permits publication."""
        return any(self.source_policy.allows(source) for source in view.sources)

    @staticmethod
    def telegram_verified(view: ProxyView) -> bool:
        """The latest success came from a Telegram data-center check (always true for MTProto)."""
        if view.status is not ProxyStatus.WORKING:
            return False
        if view.protocol is Protocol.MTPROTO:
            return True
        verified = ensure_utc(view.telegram_verified_at)
        last_success = ensure_utc(view.last_success_at)
        return verified is not None and last_success is not None and verified >= last_success

    def _not_expired(self, view: ProxyView, now: datetime) -> bool:
        expires = ensure_utc(view.expires_at)
        return expires is None or expires > now

    def is_publishable_alive(self, view: ProxyView, now: datetime) -> bool:
        """A recently working configuration from an allowed source (``all-configs.txt``)."""
        if view.status is not ProxyStatus.WORKING or not self.source_allowed(view):
            return False
        last_success = ensure_utc(view.last_success_at)
        if last_success is None or last_success < now - timedelta(hours=self.policy.max_age_hours):
            return False
        return self._not_expired(view, now)

    def verified_deep_enough(self, view: ProxyView) -> bool:
        """Whether the last successful check reached ``publishing.min_validation_level``."""
        try:
            level = ValidationLevel(view.validation_level or ValidationLevel.NONE.value)
        except ValueError:
            return False
        return level.at_least(self.policy.required_validation_level)

    def is_publishable_working(self, view: ProxyView, now: datetime) -> bool:
        """Policy for the verified-working outputs (working lists, subscription, protocol files)."""
        return (
            self.is_publishable_alive(view, now) and view.validation_level == ValidationLevel.PROTOCOL.value
        )

    # -------------------------------------------------------------- rendering

    def remark_for(self, view: ProxyView, index: int) -> str:
        """Remark applied to published links."""
        if not self.policy.rename_remarks:
            return view.remark or ""
        values = _SafeFormat(
            protocol=PROTOCOL_LABELS.get(view.protocol, view.protocol.value),
            latency=f"{round(view.latency_ms)}ms" if view.latency_ms is not None else "untested",
            category=view.quality_category.value.capitalize()
            if view.status is ProxyStatus.WORKING
            else "Untested",
            score=str(round(view.quality_score)),
            index=str(index),
            network=view.network,
            security=view.security,
        )
        try:
            remark = self.policy.remark_template.format_map(values)
        except (ValueError, IndexError):
            remark = self.policy.remark_template
        return sanitize_text(remark, max_length=100)

    def render_uri(self, view: ProxyView, index: int) -> str | None:
        """Canonical share link with the published remark (``None`` if unparsable)."""
        try:
            config = self.registry.parse(view.uri)
        except ProxyHunterError as exc:
            self.log.warning(
                "publish.unparsable", fingerprint=view.fingerprint[:12], error=describe_exception(exc)
            )
            return None
        if config.protocol is Protocol.MTPROTO:
            return self.registry.to_uri(config)
        config.remark = self.remark_for(view, index)  # a fresh object: no dataclasses.replace copy
        return self.registry.to_uri(config)

    def telegram_link(self, view: ProxyView) -> str | None:
        """Telegram link (``tg://`` or ``https://t.me/``) for MTProto / Telegram SOCKS5."""
        try:
            config = self.registry.parse(view.uri)
        except ProxyHunterError:
            return None
        try:
            return build_telegram_link(config, self.policy.telegram_link_style)
        except ValueError:
            return None

    def _entry(self, view: ProxyView, link: str) -> dict[str, Any]:
        return {
            "id": view.fingerprint[:16],
            "protocol": view.protocol.value,
            "uri": link,
            "host": view.host,
            "port": view.port,
            "network": view.network,
            "security": view.security,
            "telegram": view.is_telegram,
            "status": view.status.value,
            "latency_ms": view.latency_ms,
            "jitter_ms": view.jitter_ms,
            "throughput_kbps": view.throughput_kbps,
            "quality_score": round(view.quality_score, 2),
            "quality_category": view.quality_category.value,
            "confidence": (view.score_details or {}).get("confidence"),
            "validation_level": view.validation_level,
            "first_seen_at": isoformat(view.first_seen_at),
            "last_checked_at": isoformat(view.last_checked_at),
            "last_success_at": isoformat(view.last_success_at),
            "sources": view.public_source_names(self.source_policy),
        }

    def _json(self, payload: Any) -> str:
        if self.policy.pretty_json:
            return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"

    # ---------------------------------------------------------------- publish

    def collect(self, now: datetime | None = None) -> dict[str, list[ProxyView]]:
        """Select the views for every output according to the policy."""
        now = now or utcnow()
        alive = [
            view
            for view in self.repository.list_proxies([ProxyStatus.WORKING])
            if self.is_publishable_alive(view, now)
        ]
        # configurations whose check stopped at a shallower level (e.g. a TCP connect only) are
        # listed in all-configs.txt but never published as working
        working = [view for view in alive if view.validation_level == ValidationLevel.PROTOCOL.value]
        partial = [
            view
            for view in alive
            if view.validation_level != ValidationLevel.PROTOCOL.value and self.verified_deep_enough(view)
        ]
        recommended = [view for view in working if view.quality_score >= self.policy.min_quality_score]
        if self.policy.max_working:
            recommended = recommended[: self.policy.max_working]
        pending: list[ProxyView] = []
        if self.policy.include_untested_in_all:
            pending = [
                view
                for view in self.repository.list_proxies([ProxyStatus.PENDING])
                if self.source_allowed(view) and self._not_expired(view, now)
            ]
        return {"working": recommended, "all": alive + pending, "partial": partial}

    def telegram_links(self, view: ProxyView) -> dict[str, str]:
        """``tg://`` and ``https://t.me/`` links for a Telegram proxy (empty if unparsable)."""
        try:
            config = self.registry.parse(view.uri)
            return {style: build_telegram_link(config, style) for style in ("tg", "https")}
        except (ProxyHunterError, ValueError):
            return {}

    def render(self, now: datetime | None = None) -> RenderedOutput:
        """Build the content of every output file in memory (nothing is written)."""
        now = now or utcnow()
        selection = self.collect(now)
        working, everything = selection["working"], selection["all"]
        output = RenderedOutput(generated_at=now)

        rendered: dict[str, str] = {}
        for index, view in enumerate(everything, start=1):
            link = self.render_uri(view, index)
            if link:
                rendered[view.fingerprint] = link

        output.lists["all-configs.txt"] = [
            rendered[v.fingerprint] for v in everything if v.fingerprint in rendered
        ]
        working_rendered = [v for v in working if v.fingerprint in rendered]
        output.lists["working-configs.txt"] = [rendered[v.fingerprint] for v in working_rendered]
        for name, protocols in PROTOCOL_FILES.items():
            views = [v for v in working_rendered if v.protocol in protocols]
            if self.policy.max_per_protocol:
                views = views[: self.policy.max_per_protocol]
            output.lists[name] = [rendered[v.fingerprint] for v in views]
            output.expected_protocols[name] = set(protocols)

        subscription_protocols = set(self.policy.subscription_protocols)
        output.subscription = [
            rendered[v.fingerprint] for v in working_rendered if v.protocol in subscription_protocols
        ]

        telegram_entries: list[dict[str, Any]] = []
        telegram_lines: list[str] = []
        for view in working:
            candidate = view.protocol is Protocol.MTPROTO or (
                view.protocol is Protocol.SOCKS5 and view.is_telegram
            )
            if not candidate or not self.telegram_verified(view):
                continue  # never claim Telegram compatibility without a data-center check
            links = self.telegram_links(view)
            link = links.get(self.policy.telegram_link_style)
            if not link:
                continue
            telegram_lines.append(link)
            entry = self._entry(view, link)
            entry["type"] = view.protocol.value
            entry["links"] = links
            entry["secret_type"] = view.extra.get("secret_type")
            entry["telegram_verified"] = True
            telegram_entries.append(entry)
        output.lists["telegram-proxies.txt"] = telegram_lines
        output.expected_protocols["telegram-proxies.txt"] = {Protocol.MTPROTO, Protocol.SOCKS5}

        partial_entries = [
            {
                "id": view.fingerprint[:16],
                "protocol": view.protocol.value,
                "validation_level": view.validation_level,
                "last_checked_at": isoformat(view.last_checked_at),
            }
            for view in selection["partial"]
        ]
        output.documents["reachability.json"] = {
            "generated_at": isoformat(now),
            "count": len(partial_entries),
            "notice": "These checks did not verify end-to-end proxy functionality.",
            "configs": partial_entries,
        }
        working_entries = [self._entry(v, rendered[v.fingerprint]) for v in working_rendered]
        output.documents["working-configs.json"] = {
            "generated_at": isoformat(now),
            "count": len(working_entries),
            "notice": NOTICE,
            "configs": working_entries,
        }
        output.documents["telegram-proxies.json"] = {
            "generated_at": isoformat(now),
            "count": len(telegram_entries),
            "notice": NOTICE,
            "proxies": telegram_entries,
        }
        for view in working_rendered:
            output.sources.update(view.public_source_names(self.source_policy))
        output.counts = {name: len(lines) for name, lines in output.lists.items()}
        output.counts["subscription.txt"] = len(output.subscription)
        output.counts["working-configs.json"] = len(working_entries)
        output.counts["telegram-proxies.json"] = len(telegram_entries)
        output.counts["reachability.json"] = len(partial_entries)
        output.counts["statistics.json"] = 1

        statistics = StatisticsService.for_settings(self.repository, self.settings).compute(now)
        statistics["published"] = {
            name: count for name, count in output.counts.items() if name != "statistics.json"
        }
        output.documents["statistics.json"] = statistics
        return output

    def validate(self, output: RenderedOutput) -> None:
        """Check the rendered output before anything is written.

        Raises:
            PublishValidationError: listing the first problems found.
        """
        problems: list[str] = []
        disclosed = self.repository.disclosed_source_names(self.source_policy)
        # The same link appears in several files: parse and fingerprint each one only once.
        parsed: dict[str, tuple[Protocol, str] | str] = {}
        for name, lines in output.lists.items():
            expected = output.expected_protocols.get(name)
            fingerprints: set[str] = set()
            for number, line in enumerate(lines, start=1):
                outcome = parsed.get(line)
                if outcome is None:
                    try:
                        config = self.registry.parse(line)
                        outcome = (config.protocol, self.registry.fingerprint(config))
                    except ProxyHunterError as exc:
                        outcome = type(exc).__name__
                    parsed[line] = outcome
                if isinstance(outcome, str):
                    problems.append(f"{name}:{number}: unparsable link ({outcome})")
                    continue
                protocol, fingerprint = outcome
                if expected is not None and protocol not in expected:
                    problems.append(f"{name}:{number}: {protocol.value} link in a {name} list")
                if fingerprint in fingerprints:
                    problems.append(f"{name}:{number}: duplicate configuration")
                fingerprints.add(fingerprint)
        working_lines = output.lists.get("working-configs.txt", [])
        working_doc = output.documents.get("working-configs.json", {})
        if [entry["uri"] for entry in working_doc.get("configs", [])] != working_lines:
            problems.append("working-configs.json does not match working-configs.txt")
        if not set(output.subscription) <= set(working_lines):
            problems.append("subscription.txt contains configurations that are not published as working")
        for name in ("working-configs.json", "telegram-proxies.json"):
            document = output.documents.get(name, {})
            entries = document.get("configs", document.get("proxies", []))
            if document.get("count") != len(entries):
                problems.append(f"{name}: count does not match the number of entries")
            for entry in entries:
                if entry.get("validation_level") != ValidationLevel.PROTOCOL.value:
                    problems.append(f"{name}: missing end-to-end verification")
                    break
                hidden = set(entry.get("sources", [])) - disclosed
                if hidden:
                    problems.append(f"{name}: attribution to a non-public source")
                    break
        statistics = output.documents.get("statistics.json", {})
        if any(row.get("private") for row in statistics.get("sources", [])):
            problems.append("statistics.json lists a private source")
        if problems:
            raise PublishValidationError(
                f"{len(problems)} problem(s) in generated output: " + "; ".join(problems[:5])
            )

    def manifest(self, contents: dict[str, bytes], output: RenderedOutput) -> dict[str, Any]:
        """Manifest describing every published file (entries, size, SHA-256)."""
        policy = self.policy
        return {
            "manifest_version": 1,
            "generated_at": isoformat(output.generated_at),
            "generator": f"ProxyHunter {__version__}",
            "policy": {
                "max_age_hours": policy.max_age_hours,
                "min_quality_score": policy.min_quality_score,
                "exclude_untrusted_sources": policy.exclude_untrusted_sources,
                "require_protocol_verification": policy.require_protocol_verification,
                "min_validation_level": policy.required_validation_level.value,
                "working_validation_level": ValidationLevel.PROTOCOL.value,
                "include_untested_in_all": policy.include_untested_in_all,
                "max_working": policy.max_working,
                "max_per_protocol": policy.max_per_protocol,
            },
            "sources": sorted(output.sources),
            "files": {
                name: {
                    "entries": output.counts.get(name, 0),
                    "bytes": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                }
                for name, content in sorted(contents.items())
            },
            "notice": NOTICE,
        }

    def publish(self, now: datetime | None = None) -> PublishReport:
        """Render, validate and write every output file plus ``manifest.json``.

        Nothing is written when validation fails, so the previous results stay in place.
        """
        output = self.render(now)
        self.validate(output)
        texts: dict[str, str] = {
            name: "".join(f"{line}\n" for line in lines) for name, lines in output.lists.items()
        }
        body = "\n".join(output.subscription)
        texts["subscription.txt"] = b64encode_text(body) + "\n" if body else ""
        for name, document in output.documents.items():
            texts[name] = self._json(document)
        contents = {name: text.encode("utf-8") for name, text in texts.items()}  # encoded once
        manifest = self._json(self.manifest(contents, output)).encode("utf-8")
        directory = Path(self.policy.output_dir)
        write_files(directory, {**contents, MANIFEST_NAME: manifest})  # manifest replaced last
        report = PublishReport(output_dir=directory, generated_at=output.generated_at)
        report.files = {**output.counts, MANIFEST_NAME: len(contents)}
        self.log.info(
            "publish.finished",
            output=str(directory),
            working=output.counts.get("working-configs.txt", 0),
            total=output.counts.get("all-configs.txt", 0),
        )
        return report
