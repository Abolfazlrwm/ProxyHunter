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

import json
import os
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from proxyhunter.core.config import Settings
from proxyhunter.core.exceptions import ProxyHunterError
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


@dataclass(slots=True)
class PublishReport:
    """Files written and the number of entries in each."""

    output_dir: Path
    files: dict[str, int] = field(default_factory=dict)
    generated_at: datetime = field(default_factory=utcnow)


def atomic_write(path: Path, content: str) -> None:
    """Write ``content`` to ``path`` atomically (UTF-8, LF line endings)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        os.replace(temp_name, path)
    except BaseException:
        Path(temp_name).unlink(missing_ok=True)
        raise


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

    def is_publishable_working(self, view: ProxyView, now: datetime) -> bool:
        """Policy for verified-working outputs."""
        if view.status is not ProxyStatus.WORKING or not self.source_allowed(view):
            return False
        last_success = ensure_utc(view.last_success_at)
        if last_success is None or last_success < now - timedelta(hours=self.policy.max_age_hours):
            return False
        if (
            self.policy.require_protocol_verification
            and view.validation_level != ValidationLevel.PROTOCOL.value
        ):
            return False
        return self._not_expired(view, now)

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
        config = replace(config, remark=self.remark_for(view, index))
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
        working = [
            view
            for view in self.repository.list_proxies([ProxyStatus.WORKING])
            if self.is_publishable_working(view, now)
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
        return {"working": recommended, "all": working + pending}

    def publish(self, now: datetime | None = None) -> PublishReport:
        """Write every output file and return a report."""
        now = now or utcnow()
        output = Path(self.policy.output_dir)
        selection = self.collect(now)
        working, everything = selection["working"], selection["all"]
        report = PublishReport(output_dir=output, generated_at=now)

        def write_lines(name: str, lines: Sequence[str]) -> None:
            atomic_write(output / name, "".join(f"{line}\n" for line in lines))
            report.files[name] = len(lines)

        rendered: dict[str, str] = {}
        for index, view in enumerate(everything, start=1):
            link = self.render_uri(view, index)
            if link:
                rendered[view.fingerprint] = link

        write_lines(
            "all-configs.txt", [rendered[v.fingerprint] for v in everything if v.fingerprint in rendered]
        )
        working_links = [rendered[v.fingerprint] for v in working if v.fingerprint in rendered]
        write_lines("working-configs.txt", working_links)

        for name, protocols in PROTOCOL_FILES.items():
            views = [v for v in working if v.protocol in protocols and v.fingerprint in rendered]
            if self.policy.max_per_protocol:
                views = views[: self.policy.max_per_protocol]
            write_lines(name, [rendered[v.fingerprint] for v in views])

        subscription_views = [
            v
            for v in working
            if v.protocol in set(self.policy.subscription_protocols) and v.fingerprint in rendered
        ]
        subscription_body = "\n".join(rendered[v.fingerprint] for v in subscription_views)
        atomic_write(
            output / "subscription.txt", b64encode_text(subscription_body) + "\n" if subscription_body else ""
        )
        report.files["subscription.txt"] = len(subscription_views)

        telegram_views = [
            v
            for v in working
            if v.protocol is Protocol.MTPROTO or (v.protocol is Protocol.SOCKS5 and v.is_telegram)
        ]
        telegram_entries = []
        telegram_lines = []
        for view in telegram_views:
            link = self.telegram_link(view)
            if link:
                telegram_lines.append(link)
                entry = self._entry(view, link)
                entry["secret_type"] = view.extra.get("secret_type")
                telegram_entries.append(entry)
        write_lines("telegram-proxies.txt", telegram_lines)
        atomic_write(
            output / "telegram-proxies.json",
            self._json(
                {"generated_at": isoformat(now), "count": len(telegram_entries), "proxies": telegram_entries}
            ),
        )
        report.files["telegram-proxies.json"] = len(telegram_entries)

        working_entries = [
            self._entry(v, rendered[v.fingerprint]) for v in working if v.fingerprint in rendered
        ]
        atomic_write(
            output / "working-configs.json",
            self._json(
                {"generated_at": isoformat(now), "count": len(working_entries), "configs": working_entries}
            ),
        )
        report.files["working-configs.json"] = len(working_entries)

        statistics = StatisticsService(
            self.repository, history_days=self.settings.database.history_retention_days
        ).compute(now)
        statistics["published"] = dict(report.files)
        atomic_write(output / "statistics.json", self._json(statistics))
        report.files["statistics.json"] = 1
        self.log.info(
            "publish.finished", output=str(output), working=len(working_links), total=len(everything)
        )
        return report
