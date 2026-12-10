"""Butonlar: primary / secondary / ghost / danger ve ikon butonu.

Durumlar (QSS): default, hover, focus (mor kenar), pressed, disabled.
"""

from __future__ import annotations

from typing import Literal

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import QPushButton, QWidget

from batcave.gui.icons import icon
from batcave.gui.themes import SIZES, Status
from batcave.i18n import tr

Variant = Literal["primary", "secondary", "ghost", "danger"]

_ICON_STATUS: dict[str, Status | None] = {
    "primary": Status.NEUTRAL, "danger": Status.NEUTRAL, "secondary": None, "ghost": None,
}


class Button(QPushButton):
    def __init__(
        self,
        text: str,
        variant: Variant = "primary",
        icon_name: str | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(text, parent)
        self.setProperty("variant", variant)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        if icon_name:
            self.setIcon(icon(icon_name, _ICON_STATUS[variant]))
            self.setIconSize(QSize(SIZES.icon, SIZES.icon))


class IconButton(QPushButton):
    """Yalnızca ikon; erisilebilirlik için tooltip ZORUNLU."""

    def __init__(
        self,
        icon_name: str,
        tooltip: str,
        status: Status | None = None,
        checkable: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        if not tooltip:
            raise ValueError(tr("IconButton için tooltip zorunludur"))
        self.setProperty("variant", "icon")
        self.setIcon(icon(icon_name, status, SIZES.icon_lg))
        self.setIconSize(QSize(SIZES.icon_lg, SIZES.icon_lg))
        self.setToolTip(tooltip)
        self.setAccessibleName(tooltip)
        self.setCheckable(checkable)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
