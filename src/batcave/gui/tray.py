"""Sistem tepsisi simgesi: tepsiye küçültme ve masaüstü bildirimleri için.

Sistem tepsisi olmayan masaüstlerinde (ör. eklentisiz GNOME) simge gösterilemez;
``available`` False olur ve bu özellikler çalışıyormuş gibi davranılmaz.
"""

from __future__ import annotations

from PySide6.QtCore import QObject, Signal
from PySide6.QtWidgets import QMenu, QSystemTrayIcon

from batcave import __app_name__
from batcave.gui.branding import app_icon
from batcave.gui.themes import Status
from batcave.i18n import tr

_ICON = {Status.WARNING: QSystemTrayIcon.MessageIcon.Warning,
         Status.DANGER: QSystemTrayIcon.MessageIcon.Critical}


class TrayIcon(QObject):
    show_requested = Signal()
    quit_requested = Signal()

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.icon = QSystemTrayIcon(app_icon(), self)
        self.icon.setToolTip(__app_name__)
        self.menu = QMenu()
        self.show_action = self.menu.addAction(tr("Batcave'i göster"))
        self.show_action.triggered.connect(self.show_requested)
        self.menu.addSeparator()
        self.quit_action = self.menu.addAction(tr("Çık"))
        self.quit_action.triggered.connect(self.quit_requested)
        self.icon.setContextMenu(self.menu)
        self.icon.activated.connect(self._on_activated)

    @property
    def available(self) -> bool:
        return QSystemTrayIcon.isSystemTrayAvailable()

    @property
    def visible(self) -> bool:
        return self.icon.isVisible()

    def set_visible(self, visible: bool) -> None:
        self.icon.setVisible(visible and self.available)

    def _on_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (QSystemTrayIcon.ActivationReason.Trigger,
                      QSystemTrayIcon.ActivationReason.DoubleClick):
            self.show_requested.emit()

    def message(self, title: str, message: str, status: Status = Status.INFO) -> bool:
        """Masaüstü bildirimi gösterir; gösterilemiyorsa False döner."""
        if not self.visible or not QSystemTrayIcon.supportsMessages():
            return False
        self.icon.showMessage(title, message,
                              _ICON.get(status, QSystemTrayIcon.MessageIcon.Information))
        return True
