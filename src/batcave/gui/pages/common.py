"""Sayfalarin ortak yapi taslari.

Sayfa basligi ve aciklamasi artık Header'da gösterilir; sayfa yalnızca icerigi
cizer. ``page_description`` verilirse navigasyondaki varsayılan aciklamanin
yerine gecer.
"""

from __future__ import annotations

from PySide6.QtWidgets import QWidget

from batcave.gui.components.content import page_layout


class Page(QWidget):
    def __init__(self, title: str, subtitle: str = "") -> None:
        super().__init__()
        self.setProperty("surface", "transparent")
        self.page_title = title
        self.page_description = subtitle
        self.body = page_layout(self)

    READABLE_WIDTH = 1280

    def limit_width(self, width: int = READABLE_WIDTH) -> None:
        self.setMaximumWidth(width)
