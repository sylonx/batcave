"""Gerçek zamanlı trafik grafigi (pyqtgraph).

Performans:
* Veriler sabit boyutlu numpy halka tamponunda tutulur; her saniye yalnızca
  ``setData`` cagrilir (yeniden cizim tek seferde).
* Grafik gorunmezken ornekleme durur (``hideEvent``), CPU harcanmaz.
* Fare ile yakinlastirma/kaydirma kapalı: dashboard grafigi okunmak içindir.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import numpy as np
import pyqtgraph as pg
from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import QHBoxLayout, QSizePolicy, QVBoxLayout, QWidget

from batcave.gui.components.cards import Card
from batcave.gui.components.inputs import Dropdown
from batcave.gui.components.text import Text
from batcave.gui.formatting import format_bytes, format_rate
from batcave.gui.themes import PALETTE, SPACING, TYPE
from batcave.i18n import tr

HISTORY_SECONDS = 300
WINDOWS = {tr("Son 1 dakika"): 60, tr("Son 5 dakika"): 300, tr("Son 15 dakika"): 900,
           tr("Son 30 dakika"): 1800, tr("Son 1 saat"): 3600}
#: Ayarlar > Ağ izleme > Grafik geçmişi seçenekleri (saniye).
HISTORY_CHOICES = (300, 900, 1800, 3600)


class TrafficSampler(QObject):
    """Kaynaktan saniyede bir okuyup hiz hesaplar ve geçmişi tutar."""

    sampled = Signal(float, float)  # upload B/s, download B/s

    def __init__(self, source: Any, interval_ms: int = 1000,
                 parent: QObject | None = None, history: int = HISTORY_SECONDS) -> None:
        super().__init__(parent)
        self._source = source
        self.up = np.zeros(history, dtype=float)
        self.down = np.zeros(history, dtype=float)
        self.samples = 0
        self.total_up = 0
        self.total_down = 0
        self._last: tuple[int, int] | None = None
        self._timer = QTimer(self)
        self._timer.setInterval(interval_ms)
        self._timer.timeout.connect(self.tick)

    @property
    def counters(self) -> tuple[int, int] | None:
        """Kaynaktan okunan son (gönderilen, alınan) toplam byte."""
        return self._last

    def set_source(self, source: Any) -> None:
        """Kaynagi degistirir (or. başka ağ arayüzü); gecmis ve oturum toplamlari sifirlanir."""
        self._source = source
        self.up[:] = 0
        self.down[:] = 0
        self.samples = 0
        self.total_up = self.total_down = 0
        self._last = None
        if self.running:
            self._last = source.read()
        self.sampled.emit(0.0, 0.0)

    @property
    def history(self) -> int:
        return len(self.up)

    def set_history(self, seconds: int) -> None:
        """Tutulan geçmiş uzunluğunu değiştirir; en yeni örnekler korunur."""
        seconds = max(60, int(seconds))
        if seconds == self.history:
            return
        for name in ("up", "down"):
            old = getattr(self, name)
            new = np.zeros(seconds, dtype=float)
            keep = min(seconds, len(old))
            new[-keep:] = old[-keep:]
            setattr(self, name, new)

    @property
    def running(self) -> bool:
        return self._timer.isActive()

    def start(self) -> None:
        if not self._timer.isActive():
            self._last = None  # duraklamadan sonra yanlis sicrama olmasin
            self._timer.start()

    def stop(self) -> None:
        self._timer.stop()

    def tick(self) -> None:
        sent, recv = self._source.read()
        if self._last is not None:
            seconds = self._timer.interval() / 1000
            up = max(0.0, (sent - self._last[0]) / seconds)
            down = max(0.0, (recv - self._last[1]) / seconds)
            self.up = np.roll(self.up, -1)
            self.down = np.roll(self.down, -1)
            self.up[-1], self.down[-1] = up, down
            self.total_up += sent - self._last[0]
            self.total_down += recv - self._last[1]
            self.samples += 1
            self.sampled.emit(up, down)
        self._last = (sent, recv)


class RateAxis(pg.AxisItem):  # type: ignore[misc]
    def tickStrings(self, values: Sequence[float], scale: float, spacing: float) -> list[str]:  # noqa: N802
        return [format_rate(v).replace(".0 ", " ") if v > 0 else "0" for v in values]


class SecondsAxis(pg.AxisItem):  # type: ignore[misc]
    def tickStrings(self, values: Sequence[float], scale: float, spacing: float) -> list[str]:  # noqa: N802
        return [tr("şimdi") if abs(v) < 0.5 else tr("{v0} sn", v0=int(-v)) for v in values]


def _pen(color: str, width: float = 2.0) -> Any:
    return pg.mkPen(QColor(color), width=width)


def _alpha(color: str, a: float) -> QColor:
    c = QColor(color)
    c.setAlphaF(a)
    return c


class LegendSwatch(QWidget):
    """Lejant için kısa renkli çizgi (QSS arka plani ezmesin diye elle cizilir)."""

    def __init__(self, color: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._color = QColor(color)
        self.setFixedSize(12, 12)

    def paintEvent(self, event: Any) -> None:  # noqa: N802
        from PySide6.QtGui import QPainter

        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(self._color)
        p.drawRoundedRect(0, 4, 12, 4, 2, 2)
        p.end()


class TrafficChart(Card):
    """Kart içinde: baslik, anlık hiz lejanti, zaman penceresi seçimi ve grafik."""

    def __init__(self, sampler: TrafficSampler, title: str = tr("Ağ trafiği"),
                 parent: QWidget | None = None, plot_height: int = 260) -> None:
        super().__init__(title, parent)
        self.sampler = sampler
        self._window = 60

        self.range_select = Dropdown(self._window_labels())
        # Genişlik metinden: sabit piksel Windows fontunda (Segoe UI) metni kesiyordu.
        self.range_select.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.range_select.currentTextChanged.connect(self._on_window)
        self.header.addWidget(self.range_select)

        legend = QHBoxLayout()
        legend.setSpacing(SPACING.xl)
        self.down_value = self._legend(legend, tr("İndirme"), PALETTE.primary)
        self.up_value = self._legend(legend, tr("Yükleme"), PALETTE.info)
        legend.addStretch(1)
        self.layout_.addLayout(legend)

        self.plot = pg.PlotWidget(
            background=QColor(PALETTE.bg_card),
            axisItems={"left": RateAxis("left"), "bottom": SecondsAxis("bottom")},
        )
        self.plot.setMinimumHeight(min(200, plot_height))
        self.plot.setMaximumHeight(plot_height)
        self.plot.setMenuEnabled(False)
        self.plot.setMouseEnabled(x=False, y=False)
        self.plot.hideButtons()
        item = self.plot.getPlotItem()
        item.showGrid(x=False, y=True, alpha=0.12)
        item.setClipToView(True)
        tick_font = QFont()
        tick_font.setPixelSize(TYPE.caption)
        for name in ("left", "bottom"):
            ax = item.getAxis(name)
            ax.setPen(_pen(PALETTE.border_strong, 1))
            ax.setTextPen(_pen(PALETTE.text_muted, 1))
            ax.setStyle(tickFont=tick_font, tickLength=0)
        item.getAxis("left").setWidth(64)
        self.down_curve = self.plot.plot(
            pen=_pen(PALETTE.primary), fillLevel=0, brush=_alpha(PALETTE.primary, 0.15)
        )
        self.up_curve = self.plot.plot(
            pen=_pen(PALETTE.info), fillLevel=0, brush=_alpha(PALETTE.info, 0.08)
        )
        self.add(self.plot, 1)

        sampler.sampled.connect(self._redraw)
        self._redraw(0.0, 0.0)

    def _legend(self, row: QHBoxLayout, label: str, color: str) -> Text:
        box = QVBoxLayout()
        box.setSpacing(0)
        swatch = QHBoxLayout()
        swatch.setSpacing(SPACING.xs + 2)
        swatch.addWidget(LegendSwatch(color))
        swatch.addWidget(Text(label, "caption"))
        swatch.addStretch(1)
        value = Text("-", "mono")
        value.setProperty("role", "metric-sm")
        box.addLayout(swatch)
        box.addWidget(value)
        row.addLayout(box)
        return value

    def _window_labels(self) -> list[str]:
        return [label for label, sec in WINDOWS.items() if sec <= self.sampler.history]

    def set_history(self, seconds: int) -> None:
        """Geçmiş süresini değiştirir; seçilebilir zaman pencereleri buna göre güncellenir."""
        self.sampler.set_history(seconds)
        current = self.range_select.currentText()
        labels = self._window_labels()
        self.range_select.blockSignals(True)
        self.range_select.clear()
        self.range_select.addItems(labels)
        self.range_select.setCurrentText(current if current in labels else labels[-1])
        self.range_select.blockSignals(False)
        self._on_window(self.range_select.currentText())

    def _on_window(self, text: str) -> None:
        if text not in WINDOWS:
            return
        self._window = min(WINDOWS[text], self.sampler.history)
        self._redraw(float(self.sampler.up[-1]), float(self.sampler.down[-1]))

    def _redraw(self, up: float, down: float) -> None:
        n = self._window
        x = np.arange(-n + 1, 1, dtype=float)
        self.down_curve.setData(x, self.sampler.down[-n:])
        self.up_curve.setData(x, self.sampler.up[-n:])
        peak = max(float(self.sampler.down[-n:].max()), float(self.sampler.up[-n:].max()), 1024.0)
        self.plot.setXRange(-n + 1, 0, padding=0)
        self.plot.setYRange(0, peak * 1.15, padding=0)
        self.down_value.setText(format_rate(down))
        self.up_value.setText(format_rate(up))
        self.setToolTip(
            tr("Bu oturumda: indirilen {v0}, yüklenen {v1}",
               v0=format_bytes(self.sampler.total_down), v1=format_bytes(self.sampler.total_up))
        )

    # Gorunmezken ornekleme durur
    def showEvent(self, event: Any) -> None:  # noqa: N802
        super().showEvent(event)
        self.sampler.start()

    def hideEvent(self, event: Any) -> None:  # noqa: N802
        super().hideEvent(event)
        self.sampler.stop()


class SplitBar(QWidget):
    """İki parcali oran cubugu (or. izin ver / engelle). Renkler token'lardan."""

    def __init__(self, left_color: str = PALETTE.success, right_color: str = PALETTE.danger,
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._left, self._right = 0, 0
        self._lc, self._rc = QColor(left_color), QColor(right_color)
        self.setFixedHeight(8)

    def set_values(self, left: int, right: int) -> None:
        self._left, self._right = max(left, 0), max(right, 0)
        self.update()

    def paintEvent(self, event: Any) -> None:  # noqa: N802
        from PySide6.QtCore import QRectF
        from PySide6.QtGui import QPainter, QPainterPath

        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect())
        clip = QPainterPath()
        clip.addRoundedRect(r, 4, 4)
        p.setClipPath(clip)
        p.fillRect(r, QColor(PALETTE.bg_elevated))
        total = self._left + self._right
        if total:
            split = r.width() * self._left / total
            p.fillRect(QRectF(r.x(), r.y(), split, r.height()), self._lc)
            p.fillRect(QRectF(r.x() + split, r.y(), r.width() - split, r.height()), self._rc)
        p.end()
