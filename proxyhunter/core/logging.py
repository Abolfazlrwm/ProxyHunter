"""Structured, redacting logging built on the standard library.

Usage::

    log = get_logger(__name__)
    log.info("source.fetched", source="example", configs=42)

Two output formats are available: human friendly ``console`` and machine readable
``json`` (one object per line). A :class:`RedactionFilter` is attached to the root
handler so that *every* record - including third-party library logs - is scrubbed
of credentials before it is emitted.
"""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Mapping
from typing import IO, Any

from proxyhunter.core.redaction import redact
from proxyhunter.core.utils import isoformat, utcnow

_FIELDS_ATTR = "ph_fields"
_RESERVED = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime"}


class RedactionFilter(logging.Filter):
    """Scrub credentials from the message and structured fields of each record."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # pragma: no cover - malformed third-party format strings
            message = str(record.msg)
        record.msg = redact(message)
        record.args = None
        fields = getattr(record, _FIELDS_ATTR, None)
        if isinstance(fields, dict):
            setattr(
                record,
                _FIELDS_ATTR,
                {key: redact(value) if isinstance(value, str) else value for key, value in fields.items()},
            )
        if record.exc_text:
            record.exc_text = redact(record.exc_text)
        return True


def _record_fields(record: logging.LogRecord) -> dict[str, Any]:
    fields = dict(getattr(record, _FIELDS_ATTR, None) or {})
    for key, value in record.__dict__.items():
        if key not in _RESERVED and key != _FIELDS_ATTR and not key.startswith("_"):
            fields.setdefault(key, value)
    return fields


class JsonFormatter(logging.Formatter):
    """Render records as single-line JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": isoformat(utcnow()),
            "level": record.levelname.lower(),
            "logger": record.name,
            "event": record.getMessage(),
        }
        payload.update(_record_fields(record))
        if record.exc_info:
            payload["exception"] = redact(self.formatException(record.exc_info))
        return json.dumps(payload, default=str, ensure_ascii=False)


class ConsoleFormatter(logging.Formatter):
    """Render records as ``time level logger event key=value ...``."""

    _COLORS = {
        "DEBUG": "\033[36m",
        "INFO": "\033[32m",
        "WARNING": "\033[33m",
        "ERROR": "\033[31m",
        "CRITICAL": "\033[35m",
    }
    _RESET = "\033[0m"

    def __init__(self, *, color: bool = False) -> None:
        super().__init__()
        self._color = color

    def format(self, record: logging.LogRecord) -> str:
        level = record.levelname
        level = f"{self._COLORS.get(level, '')}{level:<7}{self._RESET}" if self._color else f"{level:<7}"
        timestamp = self.formatTime(record, "%H:%M:%S")
        fields = " ".join(f"{key}={_format_value(value)}" for key, value in _record_fields(record).items())
        line = f"{timestamp} {level} {record.name}: {record.getMessage()}"
        if fields:
            line = f"{line} {fields}"
        if record.exc_info:
            line = f"{line}\n{redact(self.formatException(record.exc_info))}"
        return line


def _format_value(value: Any) -> str:
    text = str(value)
    if " " in text or not text:
        return json.dumps(text, ensure_ascii=False)
    return text


class StructuredLogger:
    """Thin wrapper over :class:`logging.Logger` accepting keyword fields."""

    __slots__ = ("_context", "_logger")

    def __init__(self, logger: logging.Logger, context: Mapping[str, Any] | None = None) -> None:
        self._logger = logger
        self._context = dict(context or {})

    @property
    def name(self) -> str:
        """Underlying logger name."""
        return self._logger.name

    def bind(self, **context: Any) -> StructuredLogger:
        """Return a logger that adds ``context`` to every record."""
        return StructuredLogger(self._logger, {**self._context, **context})

    def is_enabled_for(self, level: int) -> bool:
        """Return whether ``level`` is enabled."""
        return self._logger.isEnabledFor(level)

    def _log(self, level: int, event: str, fields: dict[str, Any], exc_info: bool = False) -> None:
        if not self._logger.isEnabledFor(level):
            return
        merged = {**self._context, **fields}
        self._logger.log(level, event, extra={_FIELDS_ATTR: merged}, exc_info=exc_info, stacklevel=3)

    def debug(self, event: str, **fields: Any) -> None:
        """Log at DEBUG level."""
        self._log(logging.DEBUG, event, fields)

    def info(self, event: str, **fields: Any) -> None:
        """Log at INFO level."""
        self._log(logging.INFO, event, fields)

    def warning(self, event: str, **fields: Any) -> None:
        """Log at WARNING level."""
        self._log(logging.WARNING, event, fields)

    def error(self, event: str, **fields: Any) -> None:
        """Log at ERROR level."""
        self._log(logging.ERROR, event, fields)

    def exception(self, event: str, **fields: Any) -> None:
        """Log at ERROR level including the active exception traceback."""
        self._log(logging.ERROR, event, fields, exc_info=True)


def get_logger(name: str) -> StructuredLogger:
    """Return a :class:`StructuredLogger` for ``name``."""
    return StructuredLogger(logging.getLogger(name))


class _StderrHandler(logging.StreamHandler):  # type: ignore[type-arg,unused-ignore]
    """Stream handler that always writes to the *current* ``sys.stderr``.

    Resolving the stream at emit time keeps logging working when ``sys.stderr`` is
    replaced after configuration (test runners, embedding applications).
    """

    def __init__(self) -> None:
        super().__init__(sys.stderr)

    @property  # type: ignore[override,unused-ignore]
    def stream(self) -> IO[str]:
        return sys.stderr

    @stream.setter
    def stream(self, _value: IO[str]) -> None:
        return None


def configure_logging(
    level: str = "INFO",
    fmt: str = "console",
    *,
    stream: IO[str] | None = None,
) -> None:
    """Configure the root logger with a redacting handler.

    Args:
        level: Minimum level name (``DEBUG``, ``INFO``, ...).
        fmt: ``console`` or ``json``.
        stream: Output stream, defaults to ``sys.stderr``.
    """
    handler: logging.Handler = logging.StreamHandler(stream) if stream is not None else _StderrHandler()
    output = stream or sys.stderr
    handler.addFilter(RedactionFilter())
    if fmt == "json":
        handler.setFormatter(JsonFormatter())
    else:
        is_tty = hasattr(output, "isatty") and output.isatty()
        handler.setFormatter(ConsoleFormatter(color=is_tty))
    root = logging.getLogger()
    for existing in list(root.handlers):
        if getattr(existing, "_proxyhunter", False):
            root.removeHandler(existing)
    handler._proxyhunter = True  # type: ignore[attr-defined]
    root.addHandler(handler)
    root.setLevel(level.upper())
    # Keep noisy libraries quiet unless debugging.
    for noisy in ("aiohttp.access", "asyncio", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(max(logging.WARNING, root.level))
