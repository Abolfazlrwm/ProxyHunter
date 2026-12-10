"""Single-instance activation: a second launch brings the running window to the front.

The running instance listens on a per-user, per-data-folder local socket (a named pipe on
Windows). A second launch that cannot take the instance lock connects, sends ``activate``
and exits. Only that fixed message is accepted; anything else is ignored.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from PySide6.QtCore import QObject, Signal
from PySide6.QtNetwork import QLocalServer, QLocalSocket

MESSAGE = b"activate"


def server_name(home: Path) -> str:
    digest = hashlib.sha256(str(Path(home).resolve()).lower().encode("utf-8")).hexdigest()[:16]
    return f"ProxyHunterDesktop-{digest}"


class InstanceServer(QObject):
    activation_requested = Signal()

    def __init__(self, name: str, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.name = name
        self.server = QLocalServer(self)
        self.server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
        self.server.newConnection.connect(self._on_connection)

    def listen(self) -> bool:
        QLocalServer.removeServer(self.name)  # stale endpoint from a crashed instance (we hold the lock)
        return bool(self.server.listen(self.name))

    def _on_connection(self) -> None:
        while self.server.hasPendingConnections():
            socket = self.server.nextPendingConnection()
            if socket is None:
                continue
            socket.waitForReadyRead(500)
            if bytes(socket.read(len(MESSAGE)).data()) == MESSAGE:
                self.activation_requested.emit()
            socket.disconnectFromServer()
            socket.deleteLater()

    def close(self) -> None:
        self.server.close()


def notify_running_instance(name: str, timeout_ms: int = 1500) -> bool:
    """Ask the running instance to show its window. Returns ``True`` if it acknowledged the connection."""
    socket = QLocalSocket()
    socket.connectToServer(name)
    if not socket.waitForConnected(timeout_ms):
        return False
    socket.write(MESSAGE)
    socket.flush()
    socket.waitForBytesWritten(timeout_ms)
    socket.disconnectFromServer()
    return True
