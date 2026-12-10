"""Durum göstergeleri: StatusIndicator (nokta + metin) ve Badge (rozet)."""

from __future__ import annotations

from PySide6.QtWidgets import QHBoxLayout, QLabel, QWidget

from batcave.gui.components.text import Text
from batcave.gui.icons import pixmap
from batcave.gui.themes import SPACING, Status, set_status
from batcave.gui.themes.dark_theme import STATUS_COLOR


class StatusIndicator(QWidget):
    """Renk tek başına anlam taşımaz: her zaman metinle birlikte gösterilir."""

    _ICONS = {
        Status.SUCCESS: "circle-check", Status.WARNING: "triangle-alert",
        Status.DANGER: "circle-x", Status.INFO: "info", Status.NEUTRAL: "circle-dot",
        Status.ACCENT: "circle-dot", Status.MUTED: "circle-dot",
    }

    def __init__(self, text: str, status: Status = Status.NEUTRAL,
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("surface", "transparent")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACING.xs + 2)
        self.dot = QLabel()
        self.label = Text(text)
        layout.addWidget(self.dot)
        layout.addWidget(self.label)
        layout.addStretch(1)
        self.set_state(text, status)

    def set_state(self, text: str, status: Status) -> None:
        self.label.setText(text)
        self.label.set_status(status)
        self.dot.setPixmap(pixmap(self._ICONS[status], STATUS_COLOR[status], 14))


class Badge(Text):
    def __init__(self, text: str, status: Status = Status.NEUTRAL,
                 parent: QWidget | None = None) -> None:
        super().__init__(text, parent=parent)
        self.setProperty("badge", True)
        set_status(self, status)
