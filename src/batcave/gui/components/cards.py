"""Kartlar: Card (kapsayici), StatCard (metrik), InfoCard (baslik + değer)."""

from __future__ import annotations

from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QLayout, QVBoxLayout, QWidget

from batcave.gui.components.text import Text
from batcave.gui.icons import pixmap
from batcave.gui.text import tr_upper
from batcave.gui.themes import PALETTE, SIZES, SPACING, Status
from batcave.gui.themes.dark_theme import STATUS_COLOR


class Card(QFrame):
    """Tüm kart tabanlı bilesenlerin ortak kabugu (bg_card, 1px border, radius lg)."""

    def __init__(self, title: str = "", parent: QWidget | None = None,
                 interactive: bool = False) -> None:
        super().__init__(parent)
        self.setProperty("card", True)
        if interactive:
            self.setProperty("interactive", True)
        self.layout_ = QVBoxLayout(self)
        self.layout_.setContentsMargins(SPACING.lg, SPACING.lg, SPACING.lg, SPACING.lg)
        self.layout_.setSpacing(SPACING.sm)
        self.header = QHBoxLayout()
        self.header.setSpacing(SPACING.sm)
        self.title = Text(tr_upper(title), "card-title")
        self.title.setVisible(bool(title))
        self.header.addWidget(self.title, 1)
        self.layout_.addLayout(self.header)

    def add_layout(self, layout: QLayout, stretch: int = 0) -> None:
        self.layout_.addLayout(layout, stretch)

    def add(self, widget: QWidget, stretch: int = 0) -> None:
        self.layout_.addWidget(widget, stretch)


class StatCard(Card):
    """İkon + etiket + büyük metrik + alt bilgi. Dashboard metrikleri için."""

    def __init__(self, title: str, icon_name: str, value: str = "-", caption: str = "",
                 status: Status = Status.NEUTRAL, parent: QWidget | None = None) -> None:
        super().__init__(title, parent)
        self._icon_name = icon_name
        self.icon = QLabel()
        self.header.insertWidget(0, self.icon)
        self.value = Text(value, "metric")
        self.caption = Text(caption, "caption", wrap=True)
        self.add(self.value)
        self.add(self.caption)
        self.set_value(value, status, caption)

    def set_value(self, value: str, status: Status = Status.NEUTRAL,
                  caption: str | None = None) -> None:
        self.value.setText(value)
        self.value.set_status(status)
        color = STATUS_COLOR[status] if status is not Status.NEUTRAL else PALETTE.text_secondary
        self.icon.setPixmap(pixmap(self._icon_name, color, SIZES.icon))
        if caption is not None:
            self.caption.setText(caption)
            self.caption.setVisible(bool(caption))


class InfoCard(Card):
    """Baslik + tek satirlik değer (Phase 1 kartlarinin yerini alir)."""

    def __init__(self, title: str, value: str = "-", parent: QWidget | None = None) -> None:
        super().__init__(title, parent)
        self.value = Text(value, wrap=True)
        self.value.setProperty("role", "section-title")
        self.add(self.value)

    def set_value(self, text: str, status: Status = Status.NEUTRAL) -> None:
        self.value.setText(text)
        self.value.set_status(status)
