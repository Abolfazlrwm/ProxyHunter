"""MTProto :class:`~proxyhunter.protocols.base.ProtocolHandler`."""

from __future__ import annotations

from proxyhunter.core.exceptions import ConfigValidationError, ParseError
from proxyhunter.core.models import Protocol, ProxyConfig
from proxyhunter.protocols.base import CheckContext, CheckOutcome, ProtocolHandler
from proxyhunter.telegram_proxy.checker import TelegramProxyChecker
from proxyhunter.telegram_proxy.links import MTProtoSecret, build_mtproto_link, parse_telegram_link


class MTProtoHandler(ProtocolHandler):
    """``tg://proxy?server=..&port=..&secret=..`` (and ``https://t.me/proxy`` links)."""

    protocol = Protocol.MTPROTO
    schemes = ("tg",)

    def parse(self, uri: str) -> ProxyConfig:
        config = parse_telegram_link(uri)
        if config.protocol is not Protocol.MTPROTO:
            raise ParseError("not an MTProto proxy link")
        return config

    def to_uri(self, config: ProxyConfig) -> str:
        return build_mtproto_link(config, "tg")

    def identity(self, config: ProxyConfig) -> tuple[object, ...]:
        try:
            secret = MTProtoSecret.parse(config.secret or "")
        except ParseError:
            return (config.host, config.port, config.secret or "")
        return (config.host, config.port, secret.key.hex(), secret.kind.value, secret.domain or "")

    def validate(self, config: ProxyConfig) -> None:
        super().validate(config)
        try:
            MTProtoSecret.parse(config.secret or "")
        except ParseError as exc:
            raise ConfigValidationError(str(exc), category="credentials") from exc

    async def check(self, config: ProxyConfig, ctx: CheckContext) -> CheckOutcome:
        return await TelegramProxyChecker(ctx.telegram).check(config, ctx)
