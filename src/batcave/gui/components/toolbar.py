"""Sayfa ici kontrol satirlari: Toolbar, SegmentedControl, ChipGroup.

* ``Toolbar``: arama + filtreler solda, eylemler sagda; tüm sayfalarda aynı yukseklik.
* ``SegmentedControl``: 2-4 secenekten biri (or. Gelen / Giden). Klavye ile gezilebilir.
* ``ChipGroup``: kategori filtresi (tek seçim). Chip metni sayac içerebilir.
"""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtGui import QResizeEvent
from PySide6.QtWidgets import (
    QButtonGroup,
    QHBoxLayout,
    QLayout,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from batcave.gui.themes import SPACING


def _min_width(w: QWidget) -> int:
    return max(w.minimumWidth(), w.minimumSizeHint().width())


def _preferred_width(w: QWidget) -> int:
    """Filtrelerin istediği genişlik; ``setMinimumWidth`` sizeHint'ten büyük olabilir."""
    return max(w.minimumWidth(), w.sizeHint().width())


class Toolbar(QWidget):
    """Arama + filtreler solda, eylemler sagda.

    Duyarli: tek satira sigmadiginda filtreler (``add_filter``) ikinci satira iner;
    boylece 1000 px pencerede de hiçbir kontrol kesilmez veya tasmaz.
    """

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("surface", "transparent")
        col = QVBoxLayout(self)
        # En kucuk genislik filtreler ikinci satira indiginde gereken genisliktir
        # (bkz. minimumSizeHint); aksi halde sayfa yatay tasar ve kirilma hic olmaz.
        col.setSizeConstraint(QLayout.SizeConstraint.SetNoConstraint)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(SPACING.sm)
        self._top = QHBoxLayout()
        self._top.setSpacing(SPACING.sm)
        self._left = QHBoxLayout()
        self._left.setSpacing(SPACING.sm)
        self._inline = QHBoxLayout()       # filtreler (genis modda ust satirda)
        self._inline.setSpacing(SPACING.sm)
        self._right = QHBoxLayout()
        self._right.setSpacing(SPACING.sm)
        self._top.addLayout(self._left, 1)
        self._top.addLayout(self._inline)
        self._top.addLayout(self._right)
        col.addLayout(self._top)
        self._second = QHBoxLayout()       # filtreler (dar modda)
        self._second.setSpacing(SPACING.sm)
        col.addLayout(self._second)
        self._filters: list[QWidget] = []
        self._left_widgets: list[QWidget] = []
        self.wrapped = False

    def add_left(self, widget: QWidget, stretch: int = 0) -> QWidget:
        self._left.addWidget(widget, stretch)
        self._left_widgets.append(widget)
        return widget

    def add_filter(self, widget: QWidget) -> QWidget:
        self._filters.append(widget)
        (self._second if self.wrapped else self._inline).addWidget(widget)
        return widget

    def add_right(self, widget: QWidget) -> QWidget:
        self._right.addWidget(widget)
        return widget

    def finish_left(self) -> None:
        """Sol grubun sonuna esneme ekler (arama kutusu esnemiyorsa)."""
        self._left.addStretch(1)

    def minimumSizeHint(self) -> QSize:  # noqa: N802
        sp = SPACING.sm
        widths = [_min_width(w) for w in self._left_widgets if not w.isHidden()]
        for i in range(self._right.count()):
            item = self._right.itemAt(i)
            if item is not None and item.widget() is not None:
                widths.append(item.widget().sizeHint().width())  # type: ignore[union-attr]
        filters = sum(_preferred_width(w) + sp for w in self._filters if not w.isHidden())
        width = max(sum(widths) + sp * max(0, len(widths) - 1), filters)
        return QSize(width, super().minimumSizeHint().height())

    def _needed_width(self) -> int:
        sp = SPACING.sm
        widgets = [w for w in (*self._left_widgets, *self._filters) if not w.isHidden()]
        widths = [_min_width(w) if w in self._left_widgets else _preferred_width(w)
                  for w in widgets]
        for i in range(self._right.count()):
            item = self._right.itemAt(i)
            if item is not None and item.widget() is not None:
                widths.append(item.widget().sizeHint().width())  # type: ignore[union-attr]
        # Ölçüm ile yerleşim arasındaki birkaç piksellik farka karşı pay bırakılır;
        # aksi halde sınırda filtreler tek satırda kalıp sıkışabilir.
        return sum(widths) + sp * max(0, len(widths) - 1) + SPACING.lg

    def _set_wrapped(self, wrapped: bool) -> None:
        if wrapped == self.wrapped or not self._filters:
            return
        self.wrapped = wrapped
        target = self._second if wrapped else self._inline
        for w in self._filters:
            target.addWidget(w)
        if wrapped:
            self._second.addStretch(1)
        else:
            while self._second.count():
                self._second.takeAt(0)
        self.updateGeometry()

    def relayout(self) -> None:
        """Filtre gorunurlugu değiştiğinde (or. özel tarih aralığı) yeniden yerlestir."""
        self._set_wrapped(self._needed_width() > self.width())

    def resizeEvent(self, event: QResizeEvent) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._set_wrapped(self._needed_width() > event.size().width())


class _Segment(QPushButton):
    def __init__(self, text: str, position: str) -> None:
        super().__init__(text)
        self.setCheckable(True)
        self.setProperty("variant", "segment")
        self.setProperty("position", position)
        self.setCursor(Qt.CursorShape.PointingHandCursor)


class SegmentedControl(QWidget):
    """Tek secimli dugme grubu. ``value`` seçili indekstir."""

    changed = Signal(int)

    def __init__(self, options: Sequence[str], current: int = 0,
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("surface", "transparent")
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        self._group = QButtonGroup(self)
        self._group.setExclusive(True)
        self.buttons: list[QPushButton] = []
        last = len(options) - 1
        for i, text in enumerate(options):
            pos = "only" if last == 0 else "first" if i == 0 else "last" if i == last else "middle"
            b = _Segment(text, pos)
            self._group.addButton(b, i)
            self.buttons.append(b)
            row.addWidget(b)
        self.buttons[current].setChecked(True)
        self._group.idToggled.connect(self._on_toggled)

    def _on_toggled(self, index: int, checked: bool) -> None:
        if checked:
            self.changed.emit(index)

    @property
    def value(self) -> int:
        return self._group.checkedId()

    def set_value(self, index: int) -> None:
        self.buttons[index].setChecked(True)

    def setEnabled(self, enabled: bool) -> None:  # noqa: N802
        super().setEnabled(enabled)
        for b in self.buttons:
            b.setEnabled(enabled)


class ChipGroup(QWidget):
    """Tek secimli filtre çipleri. ``set_label`` ile sayac güncellenir."""

    changed = Signal(int)

    def __init__(self, options: Sequence[str], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("surface", "transparent")
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(SPACING.xs)
        self._group = QButtonGroup(self)
        self.chips: list[QPushButton] = []
        for i, text in enumerate(options):
            b = QPushButton(text)
            b.setCheckable(True)
            b.setProperty("variant", "chip")
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            self._group.addButton(b, i)
            self.chips.append(b)
            row.addWidget(b)
        row.addStretch(1)
        self.chips[0].setChecked(True)
        self._group.idToggled.connect(self._on_toggled)

    def _on_toggled(self, index: int, checked: bool) -> None:
        if checked:
            self.changed.emit(index)

    @property
    def value(self) -> int:
        return self._group.checkedId()

    def set_value(self, index: int) -> None:
        self.chips[index].setChecked(True)

    def set_label(self, index: int, text: str) -> None:
        self.chips[index].setText(text)
