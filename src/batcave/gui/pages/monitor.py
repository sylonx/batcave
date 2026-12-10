"""Network Monitor sayfasi: anlık hizlar, toplamlar, arayüz seçimi, trafik geçmişi."""

from __future__ import annotations

from PySide6.QtCore import QTimer
from PySide6.QtGui import QHideEvent, QShowEvent
from PySide6.QtWidgets import QGridLayout

from batcave.gui.components.cards import Card, StatCard
from batcave.gui.components.charts import TrafficChart, TrafficSampler
from batcave.gui.components.inputs import Dropdown
from batcave.gui.components.status import Badge
from batcave.gui.components.tables import DataTable
from batcave.gui.components.text import Text
from batcave.gui.components.toolbar import Toolbar
from batcave.gui.data.monitor import InterfaceInfo, MonitorProvider
from batcave.gui.formatting import format_bytes, format_rate
from batcave.gui.pages.common import Page
from batcave.gui.themes import SPACING, Status
from batcave.gui.workers import Task, run_in_background
from batcave.i18n import tr

ALL = tr("Tüm arayüzler")
IFACE_COLUMNS = (tr("Arayüz"), tr("Durum"), tr("Bağlantı hızı"), "MTU", "IPv4", "IPv6", "MAC",
                 tr("Gönderilen"), tr("Alınan"))


class MonitorPage(Page):
    def __init__(self, provider: MonitorProvider) -> None:
        super().__init__(tr("Ağ İzleme"))
        self._provider = provider
        self._ifaces: list[InterfaceInfo] = []
        self._task: Task | None = None

        bar = Toolbar()
        bar.add_left(Text(tr("Ağ arayüzü"), "label"))
        self.interface = Dropdown([ALL])
        self.interface.setMinimumWidth(200)
        self.interface.currentTextChanged.connect(self._on_interface)
        bar.add_left(self.interface)
        self.iface_badge = Badge("", Status.SUCCESS)
        bar.add_left(self.iface_badge)
        self.iface_meta = Text("", "caption")
        bar.add_left(self.iface_meta)
        bar.finish_left()
        self.body.addWidget(bar)

        grid = QGridLayout()
        grid.setHorizontalSpacing(SPACING.lg)
        self.upload = StatCard(tr("Yükleme hızı"), "arrow-up", "-", tr("Anlık"))
        self.download = StatCard(tr("İndirme hızı"), "arrow-down", "-", tr("Anlık"))
        self.total_up = StatCard(tr("Toplam yüklenen"), "upload", "-", tr("Ölçülüyor..."))
        self.total_down = StatCard(tr("Toplam indirilen"), "download", "-", tr("Ölçülüyor..."))
        for i, c in enumerate((self.upload, self.download, self.total_up, self.total_down)):
            grid.addWidget(c, 0, i)
            grid.setColumnStretch(i, 1)
        self.body.addLayout(grid)

        self.sampler = TrafficSampler(provider.traffic(None), parent=self)
        self.sampler.sampled.connect(self._on_sample)
        self.chart = TrafficChart(self.sampler, tr("Trafik geçmişi"), plot_height=300)
        self.body.addWidget(self.chart)

        self.iface_card = Card(tr("Ağ arayüzleri"))
        self.table = DataTable(IFACE_COLUMNS, mono_columns=(2, 3, 4, 5, 6, 7, 8),
                               stretch_column=5)
        self.table.setMinimumHeight(190)
        self.iface_card.add(self.table)
        self.body.addWidget(self.iface_card)
        self.body.addStretch(1)

        self._timer = QTimer(self)
        self._timer.setInterval(5000)
        self._timer.timeout.connect(self.refresh_interfaces)

    # ---- yasam dongusu -----------------------------------------------------------------
    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802
        super().showEvent(event)
        self.refresh_interfaces()
        self._timer.start()

    def hideEvent(self, event: QHideEvent) -> None:  # noqa: N802
        super().hideEvent(event)
        self._timer.stop()

    def refresh_interfaces(self) -> None:
        self._task = run_in_background(self._provider.interfaces, self._on_interfaces,
                                       lambda exc: self.iface_meta.setText(tr("Okunamadı: {exc}",
                                                                              exc=exc)))

    def _on_interfaces(self, ifaces: list[InterfaceInfo]) -> None:
        self._ifaces = ifaces
        current = self.interface.currentText()
        names = [ALL, *[i.name for i in ifaces]]
        if [self.interface.itemText(i) for i in range(self.interface.count())] != names:
            self.interface.blockSignals(True)
            self.interface.clear()
            self.interface.addItems(names)
            self.interface.setCurrentText(current if current in names else ALL)
            self.interface.blockSignals(False)
        rows, statuses = [], {}
        for r, i in enumerate(ifaces):
            rows.append([i.name, tr("Açık") if i.is_up else tr("Kapalı"),
                         f"{i.speed_mbps} Mbit/s" if i.speed_mbps else "-",
                         str(i.mtu) if i.mtu else "-", i.ipv4 or "-", i.ipv6 or "-",
                         i.mac or "-", format_bytes(i.bytes_sent), format_bytes(i.bytes_recv)])
            statuses[(r, 1)] = Status.SUCCESS if i.is_up else Status.MUTED
        self.table.set_rows(rows, statuses, keys=[i.name for i in ifaces])
        self.table.setFixedHeight(min(320, 44 + 36 * max(1, len(rows))))
        self._update_iface_meta()

    def _selected_iface(self) -> InterfaceInfo | None:
        name = self.interface.currentText()
        return next((i for i in self._ifaces if i.name == name), None)

    def _update_iface_meta(self) -> None:
        i = self._selected_iface()
        if i is None:
            up = sum(x.is_up for x in self._ifaces)
            self.iface_badge.setText(tr("{up} / {v0} açık", up=up, v0=len(self._ifaces)))
            self.iface_badge.set_status(Status.SUCCESS if up else Status.MUTED)
            self.iface_meta.setText(tr("Tüm arayüzlerin toplamı"))
            return
        self.iface_badge.setText(tr("Açık") if i.is_up else tr("Kapalı"))
        self.iface_badge.set_status(Status.SUCCESS if i.is_up else Status.MUTED)
        parts = [p for p in (i.ipv4, f"{i.speed_mbps} Mbit/s" if i.speed_mbps else "",
                             f"MTU {i.mtu}" if i.mtu else "") if p]
        self.iface_meta.setText("  ·  ".join(parts))

    def _on_interface(self, name: str) -> None:
        if not name:
            return
        self.sampler.set_source(self._provider.traffic(None if name == ALL else name))
        self._update_iface_meta()
        if self.table.select_key(name) is False:
            self.table.clearSelection()

    # ---- ornekler ----------------------------------------------------------------------
    def _on_sample(self, up: float, down: float) -> None:
        self.upload.set_value(format_rate(up), Status.INFO if up else Status.NEUTRAL)
        self.download.set_value(format_rate(down), Status.ACCENT if down else Status.NEUTRAL)
        counters = self.sampler.counters
        session = (tr("Bu oturumda {v0}", v0=format_bytes(self.sampler.total_up)),
                   tr("Bu oturumda {v0}", v0=format_bytes(self.sampler.total_down)))
        if counters is None:
            self.total_up.set_value("-", caption=tr("Ölçülüyor..."))
            self.total_down.set_value("-", caption=tr("Ölçülüyor..."))
            return
        self.total_up.set_value(format_bytes(counters[0]),
                                caption=tr("Açılıştan beri  ·  {v0}", v0=session[0]))
        self.total_down.set_value(format_bytes(counters[1]),
                                  caption=tr("Açılıştan beri  ·  {v0}", v0=session[1]))
