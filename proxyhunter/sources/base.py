"""Shared interface for source collectors.

A source only *fetches documents*; parsing, validation and de-duplication are
performed centrally by the collector so every source benefits from the same
security and quality rules. Custom sources subclass :class:`BaseSource`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, ClassVar

from proxyhunter.core.config import SourceDefinition
from proxyhunter.core.exceptions import ConfigurationError
from proxyhunter.core.logging import StructuredLogger, get_logger
from proxyhunter.core.models import Protocol
from proxyhunter.core.utils import utcnow

if TYPE_CHECKING:
    from proxyhunter.core.config import Settings
    from proxyhunter.core.http import SafeHttpClient


@dataclass(slots=True)
class RawDocument:
    """A fetched document plus parsing hints."""

    content: str
    origin: str
    format_hint: str = "auto"
    default_protocol: Protocol | None = None
    telegram: bool = False
    allow_web_uris: bool = False
    expires_at: datetime | None = None
    fetched_at: datetime = field(default_factory=utcnow)


@dataclass(slots=True)
class SourceContext:
    """Shared services available to sources while fetching."""

    http: SafeHttpClient
    settings: Settings
    github_token: str | None = None
    logger: StructuredLogger = field(default_factory=lambda: get_logger("proxyhunter.sources"))


class BaseSource(ABC):
    """Base class for all source collectors.

    Subclasses set :attr:`type_name`, optionally :attr:`required_fields`, and
    implement :meth:`fetch`.
    """

    type_name: ClassVar[str] = ""
    required_fields: ClassVar[tuple[str, ...]] = ()

    def __init__(self, definition: SourceDefinition) -> None:
        self.definition = definition
        missing = [name for name in self.required_fields if not getattr(definition, name, None)]
        if missing:
            raise ConfigurationError(
                f"source {definition.name!r} of type {definition.type!r} requires: {', '.join(missing)}"
            )
        if definition.format == "ip_port" and definition.default_protocol is None:
            raise ConfigurationError(
                f"source {definition.name!r}: format 'ip_port' requires default_protocol"
            )
        self.validate()

    @property
    def name(self) -> str:
        """Unique source name."""
        return self.definition.name

    def validate(self) -> None:  # noqa: B027 - optional hook, intentionally empty
        """Type-specific validation of the definition (raise ConfigurationError)."""

    def location(self) -> str:
        """Human readable, credential-free location shown in statistics."""
        return (
            self.definition.url
            or self.definition.repo
            or self.definition.channel
            or self.definition.path
            or ""
        )

    def public_location(self) -> str:
        """Location safe to store and publish (``private`` sources reveal nothing)."""
        return "private" if self.definition.private else self.location()

    def document(self, content: str, origin: str, **overrides: object) -> RawDocument:
        """Create a :class:`RawDocument` populated with the definition's parsing hints."""
        values: dict[str, object] = {
            "format_hint": self.definition.format,
            "default_protocol": self.definition.default_protocol,
            "telegram": self.definition.telegram,
            "allow_web_uris": self.definition.allow_web_uris,
        }
        values.update(overrides)
        return RawDocument(content=content, origin=origin, **values)  # type: ignore[arg-type]

    @abstractmethod
    async def fetch(self, ctx: SourceContext) -> list[RawDocument]:
        """Fetch the source's documents.

        Raises:
            SourceError | FetchError | SecurityPolicyError: on failure.
        """
