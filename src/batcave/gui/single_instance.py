"""Tek örnek: Batcave aynı kullanıcı için ikinci kez açılırsa yenisi kapanır, eskisi öne gelir.

Hem kullanıcı hem tüm kullanıcılar için oturumda başlatma açıksa (Windows'ta HKCU ve
HKLM Run kayıtları birlikte çalışır) iki pencere açılmasını da önler. Ad kullanıcıya
özeldir; farklı kullanıcıların oturumları birbirini etkilemez.
"""

from __future__ import annotations

import getpass
import hashlib

from PySide6.QtCore import QObject, Signal
from PySide6.QtNetwork import QLocalServer, QLocalSocket

_TIMEOUT_MS = 500


def server_name(user: str | None = None) -> str:
    try:
        user = user if user is not None else getpass.getuser()
    except (KeyError, OSError):  # kullanıcı adı çözülemedi
        user = ""
    return "batcave-" + hashlib.sha256(user.encode("utf-8")).hexdigest()[:16]


class SingleInstance(QObject):
    """``acquire()`` False dönerse başka bir örnek çalışıyordur (ona "göster" iletildi)."""

    activated = Signal()

    def __init__(self, name: str | None = None, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.name = name or server_name()
        self._server: QLocalServer | None = None

    def acquire(self) -> bool:
        probe = QLocalSocket()
        probe.connectToServer(self.name)
        if probe.waitForConnected(_TIMEOUT_MS):
            probe.write(b"show\n")
            probe.waitForBytesWritten(_TIMEOUT_MS)
            probe.disconnectFromServer()
            return False
        server = QLocalServer(self)
        server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
        if not server.listen(self.name):
            # Çökmüş bir örnekten kalan soket dosyası (Unix): kaldırıp yeniden dene.
            QLocalServer.removeServer(self.name)
            if not server.listen(self.name):
                return True  # kilit kurulamadı; uygulamayı yine de aç (engelleme)
        server.newConnection.connect(self._on_connection)
        self._server = server
        return True

    def _on_connection(self) -> None:
        if self._server is None:
            return
        conn = self._server.nextPendingConnection()
        if conn is not None:
            conn.disconnected.connect(conn.deleteLater)
        self.activated.emit()

    def release(self) -> None:
        if self._server is not None:
            self._server.close()
            self._server = None
