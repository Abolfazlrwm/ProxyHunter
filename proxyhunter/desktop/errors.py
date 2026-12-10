"""Credential-free, actionable error messages for dialogs (no Qt dependency)."""

from __future__ import annotations

import sqlite3

from proxyhunter.core.exceptions import ProxyHunterError
from proxyhunter.core.redaction import redact

DISK_FULL = (
    "The disk is full. Free some space on the drive that holds the ProxyHunter data folder, then try "
    "again. The task stopped; work saved before this point is kept."
)
DATABASE_LOCKED = (
    "The database is busy - another program (for example antivirus or a backup tool) is using it. "
    "Wait a moment and try again."
)
DATABASE_READ_ONLY = (
    "The database cannot be written. Check that the data folder is not read-only and that your account "
    "may write to it, or choose another database folder in Settings."
)
DATABASE_DAMAGED = (
    "The database file appears to be damaged. Restart ProxyHunter to move it aside and start fresh, or "
    "restore a backup (Settings - Restore from backup)."
)


def _is_storage_error(exc: BaseException) -> bool:
    """sqlite3/SQLAlchemy database errors and OS errors - never free-form validation messages."""
    if isinstance(exc, (sqlite3.Error, OSError)):
        return True
    database_errors = ("DBAPIError", "OperationalError", "DatabaseError")
    return any(cls.__name__ in database_errors for cls in type(exc).__mro__)


def storage_problem(exc: BaseException) -> str | None:
    """Actionable text for disk and database failures anywhere in the exception chain."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, OSError) and getattr(current, "errno", None) == 28:  # ENOSPC
            return DISK_FULL
        if not _is_storage_error(current):
            current = current.__cause__ or current.__context__
            continue
        text = " ".join(str(part) for part in (current, getattr(current, "orig", "") or "")).lower()
        if "disk is full" in text or "no space left" in text or "not enough space" in text:
            return DISK_FULL
        if "database is locked" in text or "database table is locked" in text or "database is busy" in text:
            return DATABASE_LOCKED
        if "readonly database" in text or "read-only" in text or "unable to open database" in text:
            return DATABASE_READ_ONLY
        if "malformed" in text or "file is not a database" in text:
            return DATABASE_DAMAGED
        current = current.__cause__ or current.__context__ or getattr(current, "orig", None)
    return None


def user_message(exc: BaseException) -> str:
    """A short, credential-free message suitable for a dialog."""
    storage = storage_problem(exc)
    if storage is not None:
        return storage
    if isinstance(exc, (ProxyHunterError, ValueError)) and str(exc).strip():
        return redact(str(exc).strip())[:500]
    if isinstance(exc, OSError):
        return f"System error: {redact(exc.strerror or type(exc).__name__)}"
    return f"Unexpected error ({type(exc).__name__}). Details were written to the log file."
