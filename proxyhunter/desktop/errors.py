"""Credential-free, actionable error messages for dialogs (no Qt dependency).

Classification rules:

* A user-facing ProxyHunter error (backup, restore, configuration, export...) already says what
  went wrong and where; its own message is shown. It is never reinterpreted from the exceptions
  that were being handled when it was raised.
* Database messages ("disk full", "busy", "cannot be written", "damaged") describe the user's
  live database. They are used only for SQLite/SQLAlchemy errors reached through the *explicit*
  cause chain (``raise ... from``, SQLAlchemy's ``orig``). Implicit context (an exception raised
  while another one was being handled) is not a cause, and ``raise ... from None`` hides it.
* Network errors are never storage errors, whatever their text says.
"""

from __future__ import annotations

import errno
import re
import socket
import sqlite3
from collections.abc import Iterator

from proxyhunter.core.exceptions import ProxyHunterError, StorageError
from proxyhunter.core.redaction import redact

DISK_FULL = (
    "The disk that holds the ProxyHunter data folder is full. Free some space on that drive, then try "
    "again. The task stopped; work saved before this point is kept."
)
DATABASE_LOCKED = (
    "The database is busy - another program (for example antivirus or a backup tool) is using it. "
    "Wait a moment and try again."
)
DATABASE_READ_ONLY = (
    "The database cannot be opened or written. Check that the data folder still exists (for example "
    "that its drive is connected), is not read-only and that your account may write to it, or choose "
    "another database folder in Settings."
)
DATABASE_DAMAGED = (
    "The ProxyHunter database file appears to be damaged. Restart ProxyHunter to move it aside and "
    "start fresh, or restore a backup (Settings - Restore from backup)."
)
DATABASE_OTHER = "A database error occurred. Details were written to the log file."
NETWORK = "A network error occurred ({kind}). Check your internet connection and try again."

_DATABASE_ERROR_NAMES = ("DBAPIError", "OperationalError", "DatabaseError", "IntegrityError")


def _explicit_chain(exc: BaseException) -> Iterator[BaseException]:
    """``exc`` and its explicit causes (``__cause__`` and SQLAlchemy's ``orig``), never ``__context__``."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        original = getattr(current, "orig", None)
        current = current.__cause__ or (original if isinstance(original, BaseException) else None)


def _is_network_error(exc: BaseException) -> bool:
    if isinstance(exc, ConnectionError | TimeoutError | socket.gaierror | socket.herror):
        return True
    return any(cls.__name__ in ("ClientError", "ClientConnectionError") for cls in type(exc).__mro__)


def _is_database_error(exc: BaseException) -> bool:
    if isinstance(exc, sqlite3.Error):
        return True
    return any(
        cls.__name__ in _DATABASE_ERROR_NAMES and cls.__module__.startswith("sqlalchemy")
        for cls in type(exc).__mro__
    )


def _classify_database(exc: BaseException) -> str:
    original = getattr(exc, "orig", None)
    text = f"{exc} {original or ''}".lower()
    extended = getattr(original if original is not None else exc, "sqlite_errorcode", None)
    code = extended & 0xFF if isinstance(extended, int) else None  # primary result code
    if code == sqlite3.SQLITE_FULL or "database or disk is full" in text or "disk is full" in text:
        return DISK_FULL
    if code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED) or "database is locked" in text:
        return DATABASE_LOCKED
    if code in (sqlite3.SQLITE_READONLY, sqlite3.SQLITE_CANTOPEN) or "readonly database" in text:
        return DATABASE_READ_ONLY
    if "unable to open database" in text:
        return DATABASE_READ_ONLY
    damaged_text = "malformed" in text or "not a database" in text
    if code in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB) or damaged_text:
        return DATABASE_DAMAGED
    return DATABASE_OTHER


def _disk_full_message(exc: OSError) -> str:
    # last path component for either separator: never show a full path (home folder, user name)
    name = re.split(r"[\\/]", str(exc.filename))[-1] if exc.filename else ""
    where = f" (while writing {name})" if name else ""
    return f"The disk is full{where}. Free some space on that drive, then try again."


def storage_problem(exc: BaseException) -> str | None:
    """Actionable text when ``exc`` was caused by the live database or a full disk, else ``None``."""
    for current in _explicit_chain(exc):
        if _is_network_error(current):
            return None
        if _is_database_error(current):
            return _classify_database(current)
        if isinstance(current, OSError) and current.errno == errno.ENOSPC:
            return _disk_full_message(current)
    return None


def user_message(exc: BaseException) -> str:
    """A short, credential-free message suitable for a dialog."""
    text = str(exc).strip()
    if isinstance(exc, ProxyHunterError) and not isinstance(exc, StorageError) and text:
        return redact(text)[:500]
    if isinstance(exc, ValueError) and text:
        return redact(text)[:500]
    if any(_is_network_error(current) for current in _explicit_chain(exc)):
        return NETWORK.format(kind=type(exc).__name__)
    storage = storage_problem(exc)
    if storage is not None:
        return storage
    if isinstance(exc, StorageError) and text:
        return redact(text)[:500]
    if isinstance(exc, OSError):
        return f"System error: {redact(exc.strerror or type(exc).__name__)}"
    return f"Unexpected error ({type(exc).__name__}). Details were written to the log file."
