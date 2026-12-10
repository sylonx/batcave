"""Ust bar: sayfa basligi + açıklama, sistem durumu, bildirimler, kullanıcı menusu.

Yukseklik 64 px. Sol: baslik (Page Title) ve açıklama. Sag: sistem durumu cipi,
bildirim zili (okunmamış sayisi rozetiyle) ve kullanıcı/ayarlar menusu.
"""

from __future__ import annotations

from PySide6.QtCore import QPoint, Qt, Signal
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QMenu,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from batcave.gui.components.buttons import Button, IconButton
from batcave.gui.components.notifications import Notification, NotificationCenter
from batcave.gui.components.states import StateMessage
from batcave.gui.components.status import Badge, StatusIndicator
from batcave.gui.components.text import Text
from batcave.gui.icons import icon, pixmap
from batcave.gui.themes import SIZES, SPACING, Status
from batcave.gui.themes.dark_theme import STATUS_COLOR
from batcave.i18n import tr

_ICONS = {Status.SUCCESS: "circle-check", Status.WARNING: "triangle-alert",
          Status.DANGER: "circle-x", Status.INFO: "info"}


class NotificationRow(QFrame):
    def __init__(self, n: Notification, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("notification-row", True)
        self.setProperty("unread", not n.read)
        row = QHBoxLayout(self)
        row.setContentsMargins(SPACING.md, SPACING.sm, SPACING.md, SPACING.sm)
        row.setSpacing(SPACING.sm)
        ic = QLabel()
        ic.setPixmap(pixmap(_ICONS.get(n.status, "info"), STATUS_COLOR[n.status], 16))
        row.addWidget(ic, 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(SPACING.xxs)
        col.addWidget(Text(n.title, "label"))
        if n.message:
            col.addWidget(Text(n.message, "secondary", wrap=True))
        col.addWidget(Text(n.time.strftime("%H:%M"), "caption"))
        row.addLayout(col, 1)


class NotificationPanel(QFrame):
    """Zile basinca acilan acilir panel (Qt.Popup: disari tiklayinca kapanır)."""

    def __init__(self, center: NotificationCenter, parent: QWidget | None = None) -> None:
        super().__init__(parent, Qt.WindowType.Popup)
        self.setProperty("popup", True)
        self.setFixedWidth(360)
        self._center = center
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        head = QHBoxLayout()
        head.setContentsMargins(SPACING.lg, SPACING.md, SPACING.sm, SPACING.md)
        head.addWidget(Text(tr("Bildirimler"), "section-title"), 1)
        self.mark_read = Button(tr("Tümünü okundu say"), "ghost")
        self.mark_read.clicked.connect(center.mark_all_read)
        head.addWidget(self.mark_read)
        root.addLayout(head)
        self._list_host = QWidget()
        self._list_host.setProperty("surface", "transparent")
        self._list = QVBoxLayout(self._list_host)
        self._list.setContentsMargins(0, 0, 0, 0)
        self._list.setSpacing(0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(self._list_host)
        scroll.setMaximumHeight(420)
        root.addWidget(scroll)
        center.changed.connect(self.rebuild)
        self.rebuild()

    def rebuild(self) -> None:
        while self._list.count():
            item = self._list.takeAt(0)
            widget = item.widget() if item is not None else None
            if widget is not None:
                widget.hide()
                widget.setParent(None)
                widget.deleteLater()
        if not self._center.items:
            self._list.addWidget(StateMessage(
                "bell", tr("Bildirim yok"), tr("Kural değişiklikleri ve uyarılar burada görünür.")))
        for n in self._center.items:
            self._list.addWidget(NotificationRow(n))
        self._list.addStretch(1)
        self.mark_read.setEnabled(self._center.unread > 0)
        self.adjustSize()


class Header(QFrame):
    settings_requested = Signal()
    about_requested = Signal()

    def __init__(self, notifications: NotificationCenter, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Header")
        self.setFixedHeight(SIZES.header_height)
        self._center = notifications

        row = QHBoxLayout(self)
        row.setContentsMargins(SPACING.xxl, 0, SPACING.xl, 0)
        row.setSpacing(SPACING.md)

        titles = QVBoxLayout()
        titles.setSpacing(0)
        titles.setAlignment(Qt.AlignmentFlag.AlignVCenter)
        self.title = Text("", "page-title")
        self.description = Text("", "secondary")
        titles.addWidget(self.title)
        titles.addWidget(self.description)
        row.addLayout(titles, 1)

        self.status_chip = QFrame()
        self.status_chip.setObjectName("StatusChip")
        self.status_chip.setFixedHeight(SIZES.control_height)
        chip = QHBoxLayout(self.status_chip)
        chip.setContentsMargins(SPACING.md, SPACING.xs, SPACING.md, SPACING.xs)
        self.system_status = StatusIndicator("", Status.NEUTRAL)
        chip.addWidget(self.system_status)
        row.addWidget(self.status_chip, 0, Qt.AlignmentFlag.AlignVCenter)

        divider = QFrame()
        divider.setObjectName("HeaderDivider")
        divider.setFixedSize(1, 24)
        row.addWidget(divider)

        bell_box = QHBoxLayout()
        bell_box.setSpacing(0)
        self.bell = IconButton("bell", tr("Bildirimler"))
        self.bell.clicked.connect(self._open_notifications)
        self.unread_badge = Badge("0", Status.ACCENT)
        bell_box.addWidget(self.bell)
        bell_box.addWidget(self.unread_badge)
        row.addLayout(bell_box)

        self.user_button = IconButton("user", tr("Kullanıcı ve ayarlar"))
        self.user_button.clicked.connect(self._open_user_menu)
        row.addWidget(self.user_button)

        self.user_menu = QMenu(self)
        self.user_info = QAction("", self.user_menu)
        self.user_info.setEnabled(False)
        self.user_menu.addAction(self.user_info)
        self.user_menu.addSeparator()
        act_settings = self.user_menu.addAction(icon("settings"), tr("Ayarlar"))
        act_settings.triggered.connect(self.settings_requested.emit)
        act_about = self.user_menu.addAction(icon("info"), tr("Hakkında"))
        act_about.triggered.connect(self.about_requested.emit)

        self._panel: NotificationPanel | None = None
        notifications.changed.connect(self._update_badge)
        self._update_badge()

    # ---- genel API -----------------------------------------------------------------
    def set_page(self, title: str, description: str) -> None:
        self.title.setText(title)
        self.description.setText(description)
        self.description.setVisible(bool(description))

    def set_system_status(self, text: str, status: Status, tooltip: str = "") -> None:
        self.system_status.set_state(text, status)
        self.status_chip.setToolTip(tooltip)

    def set_user_info(self, text: str) -> None:
        self.user_info.setText(text)

    # ---- ic ------------------------------------------------------------------------
    def _update_badge(self) -> None:
        n = self._center.unread
        self.unread_badge.setText(str(n) if n < 100 else "99+")
        self.unread_badge.setVisible(n > 0)
        self.bell.setToolTip(tr("Bildirimler ({n} okunmamış)", n=n) if n else tr("Bildirimler"))

    def _open_notifications(self) -> None:
        if self._panel is None:
            self._panel = NotificationPanel(self._center, self)
        self._panel.rebuild()
        pos = self.bell.mapToGlobal(QPoint(self.bell.width(), self.bell.height() + SPACING.xs))
        self._panel.move(pos.x() - self._panel.width(), pos.y())
        self._panel.show()

    def _open_user_menu(self) -> None:
        pos = self.user_button.mapToGlobal(QPoint(0, self.user_button.height() + SPACING.xs))
        self.user_menu.popup(QPoint(pos.x() - self.user_menu.sizeHint().width()
                                    + self.user_button.width(), pos.y()))
