"""Safe connectivity checks for Telegram proxies.

* MTProto proxies: optional fake-TLS handshake (HMAC-authenticated), obfuscated2
  transport, then one ``req_pq_multi`` -> ``resPQ`` exchange with a Telegram DC.
* Telegram SOCKS5 proxies: SOCKS5 handshake, CONNECT to the configured Telegram DC
  address, then the same ``req_pq_multi`` exchange over the intermediate transport.

Secrets are never logged; error messages only describe the failing stage.
"""

from __future__ import annotations

from proxyhunter.core.config import TelegramTestSettings
from proxyhunter.core.exceptions import SecurityPolicyError
from proxyhunter.core.models import Protocol, ProxyConfig, TestStage, ValidationLevel
from proxyhunter.protocols.base import CheckContext, CheckOutcome, CheckProgress, DialFunc
from proxyhunter.protocols.socks5 import socks5_connect, socks5_handshake
from proxyhunter.protocols.streams import Stream
from proxyhunter.telegram_proxy.links import MTProtoSecret, SecretType
from proxyhunter.telegram_proxy.mtproto import (
    TAG_INTERMEDIATE,
    FakeTLSStream,
    ObfuscatedStream,
    build_client_hello,
    mtproto_request_via,
    obfuscated_handshake,
    read_server_hello,
    verify_server_hello,
)


async def check_mtproto_proxy(
    dial: DialFunc, secret: MTProtoSecret, dc_id: int, progress: CheckProgress
) -> None:
    """Verify an MTProto proxy end-to-end.

    Raises:
        HandshakeError: if the proxy does not behave like a working MTProto proxy.
    """
    stream: Stream = await dial(None)
    try:
        if secret.kind is SecretType.FAKE_TLS:
            progress.enter(TestStage.HANDSHAKE)
            hello, client_random = build_client_hello(secret.domain or "", secret.key)
            await stream.write(hello)
            response = await read_server_hello(stream)
            verify_server_hello(response, client_random, secret.key)
            progress.reach(ValidationLevel.HANDSHAKE)
            stream = FakeTLSStream(stream)
        progress.enter(TestStage.TUNNEL)
        init_header, cipher = obfuscated_handshake(secret.proto_tag, dc_id, secret.key)
        obfuscated = ObfuscatedStream(stream, cipher, init_header)
        await mtproto_request_via(obfuscated, secret.proto_tag)
        progress.reach(ValidationLevel.PROTOCOL)
    finally:
        await stream.close()


async def check_socks_via_telegram(
    dial: DialFunc, config: ProxyConfig, settings: TelegramTestSettings, progress: CheckProgress
) -> None:
    """Verify a SOCKS5 proxy by reaching a Telegram data center through it."""
    stream = await dial(None)
    try:
        progress.enter(TestStage.HANDSHAKE)
        await socks5_handshake(stream, config.username, config.password)
        progress.reach(ValidationLevel.HANDSHAKE)
        progress.enter(TestStage.TUNNEL)
        address = settings.dc_addresses.get(settings.dc_id) or next(iter(settings.dc_addresses.values()))
        await socks5_connect(stream, address, settings.dc_port)
        await stream.write(TAG_INTERMEDIATE)
        await mtproto_request_via(stream, TAG_INTERMEDIATE)
        progress.reach(ValidationLevel.PROTOCOL)
    finally:
        await stream.close()


class TelegramProxyChecker:
    """Dispatches Telegram specific checks."""

    def __init__(self, settings: TelegramTestSettings) -> None:
        self.settings = settings

    def handles(self, config: ProxyConfig) -> bool:
        """Whether ``config`` should be verified through Telegram."""
        if not self.settings.allow_dc_checks:
            return False
        if config.protocol is Protocol.MTPROTO:
            return True
        return (
            config.protocol is Protocol.SOCKS5
            and config.is_telegram
            and self.settings.verify_socks_via_telegram
        )

    async def check(self, config: ProxyConfig, ctx: CheckContext) -> CheckOutcome:
        """Run the Telegram check for ``config``."""
        if not self.settings.allow_dc_checks:
            raise SecurityPolicyError("Telegram data-center checks are not authorized")
        if config.protocol is Protocol.MTPROTO:
            secret = MTProtoSecret.parse(config.secret or "")
            await check_mtproto_proxy(ctx.dial, secret, self.settings.dc_id, ctx.progress)
        else:
            await check_socks_via_telegram(ctx.dial, config, self.settings, ctx.progress)
        return CheckOutcome(ValidationLevel.PROTOCOL, detail="Telegram data center reachable")
