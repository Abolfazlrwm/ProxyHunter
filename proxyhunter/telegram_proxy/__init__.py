"""Telegram proxy subsystem: MTProto and SOCKS5 proxies shared as Telegram links.

* :mod:`.links` - parse/build ``tg://proxy``, ``tg://socks`` and ``https://t.me/...`` links
* :mod:`.mtproto` - MTProto proxy client (obfuscated2, fake-TLS, ``req_pq_multi`` check)
* :mod:`.checker` - safe connectivity checks for Telegram proxies
* :mod:`.discovery` - extraction of Telegram proxy links from text and HTML
* :mod:`.handler` - :class:`~proxyhunter.protocols.base.ProtocolHandler` for MTProto
"""
