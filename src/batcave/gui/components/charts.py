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
HISTORY_CHOICES = (300, 900, 1800, 3600)


class TrafficSampler(QObject):
    """Kaynaktan saniyede bir okuyup hiz hesaplar ve geçmişi tutar."""

    sampled = Signal(float, float)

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
            self._last = None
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


class CountRateAxis(pg.AxisItem):  # type: ignore[misc]
    def tickStrings(self, values: Sequence[float], scale: float, spacing: float) -> list[str]:  # noqa: N802
        return [format_packet_rate(v) if v > 0 else "0" for v in values]


def format_packet_rate(value: float) -> str:
    if value >= 1_000_000:
        return tr("{v0} milyon paket/sn", v0=f"{value / 1_000_000:.1f}")
    if value >= 1000:
        return tr("{v0} bin paket/sn", v0=f"{value / 1000:.1f}")
    return tr("{v0} paket/sn", v0=f"{value:.0f}")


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
                 parent: QWidget | None = None, plot_height: int = 260,
                 packets: bool = False, manage_sampler: bool = True) -> None:
        super().__init__(title, parent)
        self.sampler = sampler
        self._window = 60
        self._format = format_packet_rate if packets else format_rate
        self._manage_sampler = manage_sampler

        self.range_select = Dropdown(self._window_labels())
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
            axisItems={"left": CountRateAxis("left") if packets else RateAxis("left"),
                       "bottom": SecondsAxis("bottom")},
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
        item.getAxis("left").setWidth(96 if packets else 64)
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
        floor = 10.0 if self._format is format_packet_rate else 1024.0
        peak = max(float(self.sampler.down[-n:].max()), float(self.sampler.up[-n:].max()), floor)
        self.plot.setXRange(-n + 1, 0, padding=0)
        self.plot.setYRange(0, peak * 1.15, padding=0)
        self.down_value.setText(self._format(down))
        self.up_value.setText(self._format(up))
        self.setToolTip(
            tr("Bu oturumda: indirilen {v0}, yüklenen {v1}",
               v0=format_bytes(self.sampler.total_down), v1=format_bytes(self.sampler.total_up))
        )

    def showEvent(self, event: Any) -> None:  # noqa: N802
        super().showEvent(event)
        if self._manage_sampler:
            self.sampler.start()

    def hideEvent(self, event: Any) -> None:  # noqa: N802
        super().hideEvent(event)
        if self._manage_sampler:
            self.sampler.stop()


class LabelAxis(pg.AxisItem):  # type: ignore[misc]
    def __init__(self, orientation: str) -> None:
        super().__init__(orientation)
        self.labels: list[str] = []

    def tickStrings(self, values: Sequence[float], scale: float, spacing: float) -> list[str]:  # noqa: N802
        out = []
        for v in values:
            i = int(round(v))
            out.append(self.labels[i] if 0 <= i < len(self.labels) and abs(v - i) < 0.01 else "")
        return out


class ValueAxis(pg.AxisItem):  # type: ignore[misc]
    def __init__(self, orientation: str) -> None:
        super().__init__(orientation)
        self.formatter: Any = str

    def tickStrings(self, values: Sequence[float], scale: float, spacing: float) -> list[str]:  # noqa: N802
        return [self.formatter(v) if v > 0 else "0" for v in values]


class BarChart(QWidget):
    """Basit sütun grafiği (ör. dakika başına engellenen bağlantı, günlük kullanım)."""

    def __init__(self, color: str = PALETTE.danger, height: int = 160,
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._color = color
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.bottom_axis = LabelAxis("bottom")
        self.left_axis = ValueAxis("left")
        self.plot = pg.PlotWidget(background=QColor(PALETTE.bg_card),
                                  axisItems={"left": self.left_axis, "bottom": self.bottom_axis})
        self.plot.setFixedHeight(height)
        self.plot.setMenuEnabled(False)
        self.plot.setMouseEnabled(x=False, y=False)
        self.plot.hideButtons()
        item = self.plot.getPlotItem()
        item.showGrid(x=False, y=True, alpha=0.12)
        tick_font = QFont()
        tick_font.setPixelSize(TYPE.caption)
        for name in ("left", "bottom"):
            ax = item.getAxis(name)
            ax.setPen(_pen(PALETTE.border_strong, 1))
            ax.setTextPen(_pen(PALETTE.text_muted, 1))
            ax.setStyle(tickFont=tick_font, tickLength=0)
        self.left_axis.setWidth(64)
        self.bars = pg.BarGraphItem(x=[], height=[], width=0.7, brush=QColor(color),
                                    pen=pg.mkPen(None))
        self.plot.addItem(self.bars)
        layout.addWidget(self.plot)
        self.values: list[float] = []

    def set_data(self, values: Sequence[float], labels: Sequence[str],
                 formatter: Any = None, label_every: int = 1) -> None:
        self.values = [float(v) for v in values]
        n = len(self.values)
        self.bottom_axis.labels = list(labels)
        if formatter is not None:
            self.left_axis.formatter = formatter
        step = max(1, label_every)
        self.bottom_axis.setTicks([[(i, labels[i]) for i in range(0, n, step) if i < len(labels)]])
        self.bars.setOpts(x=np.arange(n, dtype=float), height=np.array(self.values, dtype=float),
                          width=0.7)
        peak = max(self.values, default=0.0)
        self.plot.setXRange(-0.6, max(n - 0.4, 0.4), padding=0)
        self.plot.setYRange(0, max(peak, 1.0) * 1.15, padding=0)


def export_history_csv(path: Any, sampler: TrafficSampler,
                       packets: TrafficSampler | None = None,
                       now: Any = None, interval_seconds: float = 1.0) -> int:
    """Grafik geçmişini CSV olarak yazar (en eskiden en yeniye). Satır sayısını döndürür."""
    import csv
    from datetime import datetime, timedelta
    from pathlib import Path

    path = Path(path)
    now = now or datetime.now().astimezone()
    n = min(sampler.samples, sampler.history)
    if packets is not None:
        n_packets = min(packets.samples, packets.history)
    tmp = path.with_name(path.name + ".tmp")
    try:
        with tmp.open("w", encoding="utf-8-sig", newline="") as fh:
            writer = csv.writer(fh)
            header = [tr("Zaman"), tr("İndirme (bayt/sn)"), tr("Yükleme (bayt/sn)")]
            if packets is not None:
                header += [tr("Alınan paket/sn"), tr("Gönderilen paket/sn")]
            writer.writerow(header)
            for i in range(n):
                back = n - 1 - i
                row = [(now - timedelta(seconds=back * interval_seconds)).isoformat(
                    sep=" ", timespec="seconds"),
                       f"{sampler.down[-1 - back]:.0f}", f"{sampler.up[-1 - back]:.0f}"]
                if packets is not None:
                    has = back < n_packets
                    row += [f"{packets.down[-1 - back]:.0f}" if has else "",
                            f"{packets.up[-1 - back]:.0f}" if has else ""]
                writer.writerow(row)
        tmp.replace(path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return n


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
