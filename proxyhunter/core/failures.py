"""Classification of failed connectivity tests into :class:`FailureKind` values."""

from __future__ import annotations

import ssl
from collections.abc import Iterator

from proxyhunter.core.exceptions import SecurityPolicyError
from proxyhunter.core.models import FailureKind, TestStage

_STAGE_KINDS: dict[TestStage, FailureKind] = {
    TestStage.POLICY: FailureKind.INVALID,
    TestStage.DNS: FailureKind.DNS,
    TestStage.TCP: FailureKind.UNREACHABLE,
    TestStage.TLS: FailureKind.TLS,
    TestStage.TRANSPORT: FailureKind.HANDSHAKE,
    TestStage.HANDSHAKE: FailureKind.HANDSHAKE,
    TestStage.TUNNEL: FailureKind.TUNNEL,
}


def exception_chain(exc: BaseException | None, limit: int = 8) -> Iterator[BaseException]:
    """``exc`` followed by its causes / contexts (bounded, cycle-safe)."""
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen and len(seen) < limit:
        seen.add(id(exc))
        yield exc
        exc = exc.__cause__ or exc.__context__


def classify_failure(exc: BaseException | None, stage: TestStage) -> FailureKind:
    """Failure kind for an attempt that raised ``exc`` while in ``stage``.

    Name resolution problems are always ``dns``; otherwise timeouts, certificate and TLS
    errors are recognised anywhere in the exception chain, and everything else is
    attributed to the stage that was running.
    """
    chain = list(exception_chain(exc))
    if any(isinstance(item, SecurityPolicyError) for item in chain):
        return FailureKind.BLOCKED
    if stage is TestStage.DNS:
        return FailureKind.DNS
    if any(isinstance(item, TimeoutError) for item in chain):
        return FailureKind.TIMEOUT
    if any(isinstance(item, ssl.SSLCertVerificationError) for item in chain):
        return FailureKind.CERTIFICATE
    if any(isinstance(item, ssl.SSLError) for item in chain):
        return FailureKind.TLS
    return _STAGE_KINDS.get(stage, FailureKind.ERROR)
