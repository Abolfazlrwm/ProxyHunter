"""Exception hierarchy used across ProxyHunter.

Every error raised intentionally by the project derives from :class:`ProxyHunterError`
so callers can distinguish expected operational failures from programming errors.
Messages must never contain credentials or proxy secrets; use
:func:`proxyhunter.core.redaction.redact` when composing messages from untrusted input.
"""

from __future__ import annotations


class ProxyHunterError(Exception):
    """Base class for all ProxyHunter errors."""


class ConfigurationError(ProxyHunterError):
    """Invalid or inconsistent configuration (settings file, sources, environment)."""


# Categories of rejected configurations (reported per source; never contain input data).
REJECTION_CATEGORIES = (
    "malformed",  # not a parsable share link / entry
    "encoding",  # invalid base64 or JSON payload
    "host",  # missing or invalid host name / address
    "port",  # missing or invalid port
    "credentials",  # missing or invalid UUID, password, username or MTProto secret
    "cipher",  # unknown or unsupported cipher / method
    "transport",  # invalid security, TLS / REALITY or transport parameters
    "type",  # wrongly typed value in a structured document (list where a string belongs ...)
    "too_long",  # oversized share link
    "invalid",  # other structural problems
)


class ParseError(ProxyHunterError):
    """A proxy configuration string could not be parsed.

    Attributes:
        category: One of :data:`REJECTION_CATEGORIES`, used for per-source statistics.
    """

    category = "malformed"

    def __init__(self, message: str = "", *, category: str | None = None) -> None:
        super().__init__(message)
        if category is not None:
            self.category = category


class UnsupportedProtocolError(ParseError):
    """The share link uses a protocol that ProxyHunter does not support."""


class ConfigValidationError(ProxyHunterError):
    """A parsed configuration is structurally invalid (bad UUID, port, cipher, ...).

    Attributes:
        category: One of :data:`REJECTION_CATEGORIES`, used for per-source statistics.
    """

    category = "invalid"

    def __init__(self, message: str = "", *, category: str | None = None) -> None:
        super().__init__(message)
        if category is not None:
            self.category = category


class SecurityPolicyError(ProxyHunterError):
    """An operation was refused by the security policy (SSRF, allowlist, port policy)."""


class BlockedAddressError(SecurityPolicyError, OSError):
    """A hostname resolved only to addresses that the network policy forbids.

    Inherits from :class:`OSError` so that it propagates cleanly through network
    libraries (aiohttp wraps resolver ``OSError`` instances into connector errors).
    """


class SourceError(ProxyHunterError):
    """A source could not be collected."""


class FetchError(SourceError):
    """An HTTP fetch failed.

    Attributes:
        status: HTTP status code when available.
        retryable: Whether retrying the request may succeed.
        retry_after: Server supplied ``Retry-After`` delay in seconds, if any.
    """

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        retryable: bool = False,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.retryable = retryable
        self.retry_after = retry_after


class ResponseTooLargeError(FetchError):
    """The remote resource exceeded the configured size limit."""


class ProtocolError(ProxyHunterError):
    """A protocol-level operation failed."""


class HandshakeError(ProtocolError):
    """The remote endpoint did not complete the expected protocol handshake."""


class UnsupportedFeatureError(ProtocolError):
    """The configuration uses a feature that cannot be verified by the built-in clients."""


class StorageError(ProxyHunterError):
    """Database access failed."""


class PluginError(ConfigurationError):
    """A source plugin could not be loaded or is not permitted by policy."""


class PublishValidationError(ProxyHunterError):
    """Generated output failed validation; no file was written."""
