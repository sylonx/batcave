"""Satır ici bilgi bandı (Banner) ve yan ayrıntı paneli (DetailPanel)."""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from batcave.gui.components.buttons import Button, IconButton
from batcave.gui.components.cards import Card
from batcave.gui.components.lists import KeyValueList
from batcave.gui.components.text import Text
from batcave.gui.icons import pixmap
from batcave.gui.themes import SPACING, Status, repolish
from batcave.gui.themes.dark_theme import STATUS_COLOR
from batcave.i18n import tr

_BANNER_ICON = {
    Status.INFO: "info", Status.WARNING: "triangle-alert", Status.DANGER: "circle-alert",
    Status.SUCCESS: "circle-check", Status.NEUTRAL: "info", Status.ACCENT: "info",
    Status.MUTED: "info",
}


class Banner(QFrame):
    """Sayfa üstünde kalıcı bilgi/uyarı. Toast'tan farki: kaybolmaz, baglam verir."""

    def __init__(self, title: str, message: str = "", status: Status = Status.INFO,
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("banner", True)
        row = QHBoxLayout(self)
        row.setContentsMargins(SPACING.md, SPACING.sm + 2, SPACING.md, SPACING.sm + 2)
        row.setSpacing(SPACING.md)
        self._icon = QLabel()
        row.addWidget(self._icon, 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(SPACING.xxs)
        self.title = Text(title)
        self.title.setProperty("role", "label")
        self.message = Text(message, "secondary", wrap=True)
        col.addWidget(self.title)
        col.addWidget(self.message)
        row.addLayout(col, 1)
        self._row = row
        self.set_content(title, message, status)

    def add_action(self, widget: QWidget) -> QWidget:
        """Sağ tarafa düğme ekler (ör. "Günlüğü al")."""
        self._row.addWidget(widget, 0, Qt.AlignmentFlag.AlignVCenter)
        return widget

    def set_content(self, title: str, message: str = "", status: Status = Status.INFO) -> None:
        self.status = status
        self.setProperty("status", status.value)
        self._icon.setPixmap(pixmap(_BANNER_ICON[status], STATUS_COLOR[status], 18))
        self.title.setText(title)
        self.message.setText(message)
        self.message.setVisible(bool(message))
        repolish(self)


class DetailPanel(Card):
    """Tablonun saginda acilan ayrıntı paneli: baslik, anahtar/değer listesi, eylemler."""

    closed = Signal()

    def __init__(self, title: str = tr("Ayrıntılar"), width: int = 320,
                 parent: QWidget | None = None) -> None:
        super().__init__(title, parent)
        self.setFixedWidth(width)
        close = IconButton("x", tr("Ayrıntı panelini kapat"))
        close.clicked.connect(self.close_panel)
        self.header.addWidget(close)
        self.heading = Text("", "section-title", wrap=True)
        self.layout_.addWidget(self.heading)
        self.subheading = Text("", "caption", wrap=True)
        self.layout_.addWidget(self.subheading)
        self.fields = KeyValueList()
        self.layout_.addSpacing(SPACING.xs)
        self.layout_.addWidget(self.fields)
        self.action_box = QVBoxLayout()
        self.action_box.setSpacing(SPACING.sm)
        self.layout_.addStretch(1)
        self.layout_.addLayout(self.action_box)
        self.setVisible(False)

    def show_item(self, heading: str, rows: Sequence[tuple[str, str]],
                  mono_keys: Sequence[str] = (), subheading: str = "") -> None:
        self.heading.setText(heading)
        self.subheading.setText(subheading)
        self.subheading.setVisible(bool(subheading))
        self.fields.set_rows(rows, mono_keys)
        self.setVisible(True)

    def add_action(self, button: Button) -> Button:
        self.action_box.addWidget(button)
        return button

    def close_panel(self) -> None:
        self.setVisible(False)
        self.closed.emit()
