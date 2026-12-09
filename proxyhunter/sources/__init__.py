"""Pluggable source collectors.

Every collector implements :class:`proxyhunter.sources.base.BaseSource` and is
independent from the others; the :class:`proxyhunter.sources.collector.Collector`
runs them concurrently and merges the results.
"""

from proxyhunter.sources.base import BaseSource, RawDocument, SourceContext
from proxyhunter.sources.registry import available_source_types, create_source, register_source_type

__all__ = [
    "BaseSource",
    "RawDocument",
    "SourceContext",
    "available_source_types",
    "create_source",
    "register_source_type",
]
