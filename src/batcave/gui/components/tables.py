"""DataTable: tüm sayfalarda aynı gorunen ve davranan tablo.

* Satır seçimi tam satır, coklu seçim yok (varsayılan).
* Başlığa tıklayarak sıralama, yatay kaydirma, satır yüksekliği sabit.
* ``mono_columns``: IP, port, PID gibi teknik değerler monospace gösterilir.
* Hucre metni uzunsa tooltip ile tamami gorulur.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon, QResizeEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHeaderView,
    QTableWidget,
    QTableWidgetItem,
    QWidget,
)

from batcave.gui.text import sort_key
from batcave.gui.themes import Status, qcolor
from batcave.gui.themes.fonts import mono_font

ROW_HEIGHT = 36
KEY_ROLE = Qt.ItemDataRole.UserRole + 1
SORT_ROLE = Qt.ItemDataRole.UserRole + 2
MAX_AUTO_WIDTH = 240      # icerige gore boyutlanan sutunlarin ust siniri
FILL_MIN_WIDTH = 180      # genisleyen sutunun alt siniri
FILL_KEEP_WIDTH = 260    # sığdırırken genişleyen sütun bunun altına inmez
SHRINK_MIN_WIDTH = 120    # sığdırmak için daraltılan sütunların alt sınırı


def _natural(text: str) -> tuple[int, float, str]:
    try:
        return (0, float(text), "")
    except ValueError:
        return (1, 0.0, sort_key(text))


class _SortItem(QTableWidgetItem):
    """Sayilar sayisal, metinler harf duyarsiz siralanir; SORT_ROLE varsa o kullanılır."""

    def __lt__(self, other: QTableWidgetItem) -> bool:
        a, b = self.data(SORT_ROLE), other.data(SORT_ROLE)
        if a is not None and b is not None:
            return bool(a < b)
        return _natural(self.text()) < _natural(other.text())


class DataTable(QTableWidget):
    def __init__(self, columns: Sequence[str], mono_columns: Iterable[int] = (),
                 stretch_column: int | None = None, parent: QWidget | None = None,
                 sort_column: int = 0, descending: bool = False) -> None:
        super().__init__(0, len(columns), parent)
        self.setHorizontalHeaderLabels(list(columns))
        self._mono = set(mono_columns)
        self._mono_font = mono_font()
        self._sized = False
        #: Kullanıcı bir sütunu elle boyutlandırana kadar yeni veride yeniden boyutlandır.
        self._auto = True
        self._sized_rows = -1
        self.verticalHeader().setVisible(False)
        self.verticalHeader().setDefaultSectionSize(ROW_HEIGHT)
        self.setShowGrid(False)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setWordWrap(False)
        self.setSortingEnabled(True)
        header = self.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setHighlightSections(False)
        header.setMinimumSectionSize(64)
        # ``stretch_column`` kalan genisligi alir ama FILL_MIN_WIDTH'in altina inmez;
        # yer yetmezse tablo yatay kayar (icerik anlamsizca kesilmez).
        self._fill = stretch_column
        self._fill_min = FILL_MIN_WIDTH
        if stretch_column is None:
            header.setStretchLastSection(True)
        header.setSortIndicator(sort_column, Qt.SortOrder.DescendingOrder if descending
                                else Qt.SortOrder.AscendingOrder)
        header.sectionResized.connect(self._on_section_resized)
        self._fitting = False

    def set_rows(self, rows: Sequence[Sequence[str]],
                 statuses: dict[tuple[int, int], Status] | None = None,
                 keys: Sequence[object] | None = None,
                 icons: dict[tuple[int, int], QIcon] | None = None,
                 sort_values: dict[tuple[int, int], object] | None = None) -> None:
        """Satirlari yeniden doldurur.

        ``keys``: her satirin kimliği (siralamadan bagimsiz; ``selected_key`` dondurur).
        Seçili satır, aynı anahtar yeni veride varsa korunur.
        """
        statuses = statuses or {}
        icons = icons or {}
        sort_values = sort_values or {}
        previous = self.selected_key()
        self.blockSignals(True)
        self.setSortingEnabled(False)
        self.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, text in enumerate(row):
                item = _SortItem(text)
                sv = sort_values.get((r, c))
                if sv is not None:
                    item.setData(SORT_ROLE, sv)
                item.setToolTip(text)
                if c in self._mono:
                    item.setFont(self._mono_font)
                status = statuses.get((r, c))
                if status is not None:
                    item.setForeground(qcolor(status))
                ic = icons.get((r, c))
                if ic is not None:
                    item.setIcon(ic)
                if c == 0 and keys is not None:
                    item.setData(KEY_ROLE, keys[r])
                self.setItem(r, c, item)
        self.setSortingEnabled(True)
        self.clearSelection()
        if previous is not None and keys is not None:
            self.select_key(previous)
        self.blockSignals(False)
        self.itemSelectionChanged.emit()
        if rows and (not self._sized or (self._auto and len(rows) != self._sized_rows)):
            # Sütunları içeriğe göre boyutla; kullanıcı elle değiştirdiyse ona dokunma.
            self._fitting = True
            self.resizeColumnsToContents()
            for c in range(self.columnCount()):
                w = self.columnWidth(c) + 16
                if c == self._fill:
                    self._fill_min = max(FILL_MIN_WIDTH, min(w, 320))
                else:
                    self.setColumnWidth(c, min(w, MAX_AUTO_WIDTH))
            self._shrink_to_viewport()
            self._fitting = False
            self._sized = True
            self._sized_rows = len(rows)
            self._fit()

    def _shrink_to_viewport(self) -> None:
        """Sütunlar görünür alana sığmıyorsa en genişlerden başlayarak daralt (en az
        SHRINK_MIN_WIDTH). Kırpılan hücrelerin tam metni ipucunda görünür."""
        if self._fill is None:
            return
        cols = list(range(self.columnCount()))
        widths = {c: self.columnWidth(c) for c in cols}
        widths[self._fill] = self._fill_min
        # Genişleyen sütun (çoğunlukla ad) son çare olarak daraltılır.
        floor = {c: max(FILL_MIN_WIDTH, min(self._fill_min, FILL_KEEP_WIDTH))
                 if c == self._fill else SHRINK_MIN_WIDTH for c in cols}
        scrollbar = 0 if self.verticalScrollBar().isVisible() else \
            self.verticalScrollBar().sizeHint().width()
        excess = sum(widths.values()) - (self.viewport().width() - scrollbar - 2)
        while excess > 0:
            shrinkable = [c for c in cols if widths[c] > floor[c]]
            if not shrinkable:
                break
            widest = max(shrinkable, key=lambda c: widths[c])
            step = min(excess, widths[widest] - floor[widest], 4)
            widths[widest] -= step
            excess -= step
        self._fill_min = widths.pop(self._fill)
        for c, w in widths.items():
            self.setColumnWidth(c, w)

    # ---- genisleyen sutun ------------------------------------------------------------
    def _fit(self) -> None:
        if self._fill is None or self._fitting:
            return
        others = sum(self.columnWidth(c) for c in range(self.columnCount()) if c != self._fill)
        self._fitting = True
        try:
            self.setColumnWidth(self._fill,
                                max(self._fill_min, self.viewport().width() - others))
        finally:
            self._fitting = False

    def _on_section_resized(self, index: int, _old: int, _new: int) -> None:
        if self._fitting:
            return
        if index != self._fill:
            self._auto = False           # kullanıcı sürükleyerek değiştirdi
            self._fit()

    def resizeEvent(self, event: QResizeEvent) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._fit()

    def selected_key(self) -> object | None:
        rows = self.selectionModel().selectedRows() if self.selectionModel() else []
        if not rows:
            return None
        item = self.item(rows[0].row(), 0)
        return item.data(KEY_ROLE) if item is not None else None

    def select_key(self, key: object) -> bool:
        for r in range(self.rowCount()):
            item = self.item(r, 0)
            if item is not None and item.data(KEY_ROLE) == key:
                self.selectRow(r)
                return True
        return False
