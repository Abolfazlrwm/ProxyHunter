"""ProxyHunter Desktop - a PySide6 desktop front end for the ProxyHunter core.

Layers (the Qt-free modules are importable and testable without PySide6):

* :mod:`.paths` - per-user data directories and bundled resources
* :mod:`.preferences` - persistent, validated user settings (JSON)
* :mod:`.scope` - fail-closed authorization scope for active endpoint tests
* :mod:`.exporter` - verified local exports (metadata or explicit share links)
* :mod:`.service` - facade over the core pipeline, repository and statistics
* :mod:`.jobs` / :mod:`.ui` - Qt background jobs and widgets
"""

from __future__ import annotations

APP_NAME = "ProxyHunter Desktop"
APP_ID = "ProxyHunterDesktop"
ORGANIZATION = "ProxyHunter"
__version__ = "0.2.0"

__all__ = ["APP_ID", "APP_NAME", "ORGANIZATION", "__version__"]
