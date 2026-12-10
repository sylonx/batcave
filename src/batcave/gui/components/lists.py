"""Liste bilesenleri: KeyValueList (bilgi satirlari) ve EventList (olay akisi)."""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QGridLayout, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from batcave.gui.components.status import Badge
from batcave.gui.components.text import Text
from batcave.gui.formatting import format_relative
from batcave.gui.icons import pixmap
from batcave.gui.themes import SPACING, Status
from batcave.gui.themes.dark_theme import STATUS_COLOR

LONG_VALUE = 40
#: Değer sütununda tek satıra sığan en geniş teknik değer (piksel)
LONG_VALUE_PX = 180


def _breakable(value: str) -> str:
    """Bosluksuz uzun degerlere (yol, IPv6) gorunmez kirilma noktasi ekler."""
    out = []
    for ch in value:
        out.append(ch)
        if ch in "/\\.:-_":
            out.append("\u200b")
    return "".join(out)


class KeyValueList(QWidget):
    """Etiket solda (ikincil), değer sagda. ``mono_keys`` teknik değerler için."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("surface", "transparent")
        self._grid = QGridLayout(self)
        self._grid.setContentsMargins(0, 0, 0, 0)
        self._grid.setHorizontalSpacing(SPACING.md)
        self._grid.setVerticalSpacing(SPACING.sm)
        self._grid.setColumnStretch(1, 1)
        self.values: dict[str, Text] = {}

    def set_rows(self, rows: Sequence[tuple[str, str]], mono_keys: Sequence[str] = ()) -> None:
        while self._grid.count():
            item = self._grid.takeAt(0)
            w = item.widget() if item is not None else None
            if w is not None:
                w.hide()
                w.deleteLater()
        self.values.clear()
        r = 0
        for key, value in rows:
            self._grid.addWidget(Text(key, "secondary"), r, 0, Qt.AlignmentFlag.AlignTop)
            v = Text(value, "mono" if key in mono_keys else "body", wrap=True, selectable=True)
            # Uzunluk piksel ile ölçülür: dar panelde 36 karakterlik bir Windows yolu bile
            # değer sütununa sığmaz ve anlamsız yerlerden kırılırdı.
            long = key in mono_keys and (
                len(value) > LONG_VALUE
                or v.fontMetrics().horizontalAdvance(value) > LONG_VALUE_PX)
            if long:
                v.setText(_breakable(value))
            v.setToolTip(value if long else "")
            if long:
                # Uzun yol/adres: etiketin altinda tam genislikte, ayiricilardan kirilir.
                r += 1
                v.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
                self._grid.addWidget(v, r, 0, 1, 2)
            else:
                v.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignTop)
                self._grid.addWidget(v, r, 1)
            self.values[key] = v
            r += 1


class EventRow(QFrame):
    def __init__(self, icon_name: str, status: Status, title: str, meta: str, when: str,
                 badge: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("list-row", True)
        row = QHBoxLayout(self)
        row.setContentsMargins(0, SPACING.sm, 0, SPACING.sm)
        row.setSpacing(SPACING.md)
        ic = QLabel()
        ic.setPixmap(pixmap(icon_name, STATUS_COLOR[status], 16))
        row.addWidget(ic, 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(SPACING.xxs)
        col.addWidget(Text(title))
        if meta:
            col.addWidget(Text(meta, "mono"))
        row.addLayout(col, 1)
        right = QVBoxLayout()
        right.setSpacing(SPACING.xs)
        b = Badge(badge, status)
        right.addWidget(b, 0, Qt.AlignmentFlag.AlignRight)
        t = Text(when, "caption")
        t.setAlignment(Qt.AlignmentFlag.AlignRight)
        right.addWidget(t)
        row.addLayout(right)


class EventList(QWidget):
    """Olay satirlari; ``set_items`` ile yenilenir."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("surface", "transparent")
        self._col = QVBoxLayout(self)
        self._col.setContentsMargins(0, 0, 0, 0)
        self._col.setSpacing(0)
        self.rows: list[EventRow] = []

    def set_items(self, items: Sequence[EventRow]) -> None:
        for r in self.rows:
            r.hide()
            r.deleteLater()
        self.rows = list(items)
        for r in self.rows:
            self._col.addWidget(r)

    @staticmethod
    def relative(t: object) -> str:
        return format_relative(t)  # type: ignore[arg-type]
