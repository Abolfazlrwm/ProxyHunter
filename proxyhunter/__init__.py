"""ProxyHunter - smart multi-source proxy aggregator, validator and Telegram proxy monitor.

The package is organised in independent layers:

* :mod:`proxyhunter.core` - configuration, security, validation, testing, scoring, publishing
* :mod:`proxyhunter.protocols` - protocol parsers and protocol-level handshake clients
* :mod:`proxyhunter.telegram_proxy` - Telegram MTProto / SOCKS5 proxy subsystem
* :mod:`proxyhunter.sources` - pluggable source collectors
* :mod:`proxyhunter.database` - SQLAlchemy storage layer
* :mod:`proxyhunter.api` - optional FastAPI service
* :mod:`proxyhunter.dashboard` - optional static dashboard
"""

from __future__ import annotations

__version__ = "2.0.0rc1"
__all__ = ["__version__"]
