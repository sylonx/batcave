"""İlerleme göstergeleri: ProgressBar (belirli/belirsiz) ve Spinner."""

from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QPainter, QPaintEvent, QTransform
from PySide6.QtWidgets import QProgressBar, QWidget

from batcave.gui.icons import pixmap
from batcave.gui.themes import PALETTE, SIZES


class ProgressBar(QProgressBar):
    def __init__(self, parent: QWidget | None = None, indeterminate: bool = False) -> None:
        super().__init__(parent)
        self.setTextVisible(False)
        if indeterminate:
            self.setRange(0, 0)


class Spinner(QWidget):
    """Donen yükleniyor ikonu. Gorunmezken zamanlayici durur (CPU harcamaz)."""

    def __init__(self, size: int = SIZES.icon_lg, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._size = size
        self._angle = 0
        self._pix = pixmap("loader-circle", PALETTE.primary_secondary, size)
        self.setFixedSize(size, size)
        self._timer = QTimer(self)
        self._timer.setInterval(16 * 4)
        self._timer.timeout.connect(self._tick)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)

    def showEvent(self, event: object) -> None:  # noqa: N802
        self._timer.start()

    def hideEvent(self, event: object) -> None:  # noqa: N802
        self._timer.stop()

    def _tick(self) -> None:
        self._angle = (self._angle + 30) % 360
        self.update()

    def paintEvent(self, event: QPaintEvent) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        c = self._size / 2
        p.setTransform(QTransform().translate(c, c).rotate(self._angle).translate(-c, -c))
        p.drawPixmap(0, 0, self._size, self._size, self._pix)
        p.end()
