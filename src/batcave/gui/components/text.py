"""Tipografi rolleri: ``Text("Baslik", "page-title")``."""

from __future__ import annotations

from typing import Literal

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QWidget

from batcave.gui.themes import Status, set_status

Role = Literal[
    "page-title", "section-title", "card-title", "metric", "body", "secondary", "label",
    "caption", "mono", "error-text",
]


class Text(QLabel):
    def __init__(
        self,
        text: str = "",
        role: Role = "body",
        status: Status = Status.NEUTRAL,
        parent: QWidget | None = None,
        selectable: bool = False,
        wrap: bool = False,
    ) -> None:
        super().__init__(text, parent)
        if role != "body":
            self.setProperty("role", role)
        if status is not Status.NEUTRAL:
            self.setProperty("status", status.value)
        if selectable or role == "mono":
            self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.setWordWrap(wrap)

    def set_status(self, status: Status) -> None:
        set_status(self, status)
