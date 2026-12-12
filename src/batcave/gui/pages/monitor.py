"""Network Monitor sayfasi: anlık hızlar, toplamlar, engellenen bağlantılar, en çok
bağlantı açan uygulamalar, günlük kullanım, gecikme ve arayüz ayrıntıları."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import shiboken6
from PySide6.QtCore import QTimer, Signal
from PySide6.QtGui import QHideEvent, QShowEvent
from PySide6.QtWidgets import QFileDialog, QGridLayout, QHBoxLayout, QSizePolicy, QVBoxLayout

from batcave.gui.components.buttons import Button
from batcave.gui.components.cards import Card, StatCard
from batcave.gui.components.charts import (
    BarChart,
    TrafficChart,
    TrafficSampler,
    export_history_csv,
    format_packet_rate,
)
from batcave.gui.components.inputs import Dropdown
from batcave.gui.components.status import Badge
from batcave.gui.components.tables import DataTable
from batcave.gui.components.text import Text
from batcave.gui.components.toolbar import SegmentedControl, Toolbar
from batcave.gui.data.monitor import BlockedSummary, InterfaceInfo, MonitorProvider, TopTalkers
from batcave.gui.formatting import format_bytes, format_rate
from batcave.gui.pages.common import Page
from batcave.gui.themes import PALETTE, SPACING, Status
from batcave.gui.workers import Task, run_in_background
from batcave.i18n import tr
from batcave.services.latency import LatencyResult
from batcave.services.traffic_usage import DailyUsage

ALL = tr("Tüm arayüzler")
IFACE_COLUMNS = (tr("Arayüz"), tr("Durum"), tr("Bağlantı hızı"), "MTU", "IPv4", "IPv6", "MAC",
                 tr("Gönderilen"), tr("Alınan"), tr("Hata (gelen/giden)"),
                 tr("Düşen (gelen/giden)"))
BLOCKED_WINDOWS = ((tr("Son 1 saat"), 3600, 60), (tr("Son 24 saat"), 86_400, 3600))
USAGE_DAYS = 30
LATENCY_EVERY_MS = 15_000
INSIGHTS_EVERY_MS = 5000


def latency_text(r: LatencyResult) -> str:
    return f"{r.ms:.1f} ms" if r.ms is not None else "-"


def latency_status(r: LatencyResult) -> Status:
    if r.ms is None:
        return Status.MUTED
    if r.ms < 50:
        return Status.SUCCESS
    return Status.WARNING if r.ms < 150 else Status.DANGER


def _count_table(columns: tuple[str, str]) -> DataTable:
    table = DataTable(columns, mono_columns=(0, 1), stretch_column=0, sort_column=1,
                      descending=True)
    table.setFixedHeight(44 + 36 * 5)
    return table


def _pair(title: str, table: DataTable) -> QVBoxLayout:
    box = QVBoxLayout()
    box.setSpacing(SPACING.xs)
    box.addWidget(Text(title, "label"))
    box.addWidget(table)
    return box


class MonitorPage(Page):
    notify = Signal(str, str, object)

    def __init__(self, provider: MonitorProvider) -> None:
        super().__init__(tr("Ağ İzleme"))
        self._provider = provider
        self._ifaces: list[InterfaceInfo] = []
        self._task: Task | None = None
        self._insight_task: Task | None = None
        self._latency_task: Task | None = None
        self._insight_busy = False
        self._latency_busy = False
        self.latency_target = "1.1.1.1"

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
        self.unit = SegmentedControl([tr("Bayt/sn"), tr("Paket/sn")])
        self.unit.changed.connect(self._on_unit)
        bar.add_right(self.unit)
        self.export_button = Button(tr("CSV'ye aktar"), "secondary", "file-down")
        self.export_button.setToolTip(tr("Trafik geçmişini CSV dosyası olarak kaydet"))
        self.export_button.clicked.connect(self._export_dialog)
        bar.add_right(self.export_button)
        self.body.addWidget(bar)

        grid = QGridLayout()
        grid.setHorizontalSpacing(SPACING.lg)
        grid.setVerticalSpacing(SPACING.lg)
        self.upload = StatCard(tr("Yükleme hızı"), "arrow-up", "-", tr("Anlık"))
        self.download = StatCard(tr("İndirme hızı"), "arrow-down", "-", tr("Anlık"))
        self.total_up = StatCard(tr("Toplam yüklenen"), "upload", "-", tr("Ölçülüyor..."))
        self.total_down = StatCard(tr("Toplam indirilen"), "download", "-", tr("Ölçülüyor..."))
        self.gateway_ping = StatCard(tr("Ağ geçidi gecikmesi"), "network", "-",
                                     tr("Ölçülüyor..."))
        self.internet_ping = StatCard(tr("İnternet gecikmesi"), "globe", "-",
                                      tr("Ölçülüyor..."))
        self.today_usage = StatCard(tr("Bugünkü kullanım"), "history", "-",
                                    tr("Batcave açıkken ölçülür"))
        self.errors = StatCard(tr("Hata / düşen paket"), "triangle-alert", "-",
                               tr("Açılıştan beri"))
        cards = (self.upload, self.download, self.total_up, self.total_down,
                 self.gateway_ping, self.internet_ping, self.today_usage, self.errors)
        for i, c in enumerate(cards):
            grid.addWidget(c, i // 4, i % 4)
        for col in range(4):
            grid.setColumnStretch(col, 1)
        self.body.addLayout(grid)

        self.sampler = TrafficSampler(provider.traffic(None), parent=self)
        self.sampler.sampled.connect(self._on_sample)
        self.packet_sampler = TrafficSampler(provider.packets(None), parent=self)
        self.chart = TrafficChart(self.sampler, tr("Trafik geçmişi"), plot_height=300,
                                  manage_sampler=False)
        self.packet_chart = TrafficChart(self.packet_sampler, tr("Paket geçmişi"),
                                         plot_height=300, packets=True, manage_sampler=False)
        self.packet_chart.hide()
        self.body.addWidget(self.chart)
        self.body.addWidget(self.packet_chart)

        self.blocked_card = Card(tr("Engellenen bağlantılar"))
        self.blocked_window = Dropdown([label for label, _, _ in BLOCKED_WINDOWS])
        self.blocked_window.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.blocked_window.currentIndexChanged.connect(lambda _i: self.refresh_insights())
        self.blocked_card.header.addWidget(self.blocked_window)
        self.blocked_total = Text("-", "caption", wrap=True)
        self.blocked_card.add(self.blocked_total)
        self.blocked_chart = BarChart(PALETTE.danger, 150)
        self.blocked_card.add(self.blocked_chart)
        row = QHBoxLayout()
        row.setSpacing(SPACING.lg)
        self.top_addresses = _count_table((tr("Adres"), tr("Engelleme")))
        self.top_ports = _count_table((tr("Port"), tr("Engelleme")))
        row.addLayout(_pair(tr("En çok engellenen adresler"), self.top_addresses), 1)
        row.addLayout(_pair(tr("En çok engellenen portlar"), self.top_ports), 1)
        self.blocked_card.add_layout(row)
        self.body.addWidget(self.blocked_card)

        self.talkers_card = Card(tr("Bağlantılar"))
        row = QHBoxLayout()
        row.setSpacing(SPACING.lg)
        self.top_processes = _count_table((tr("Uygulama"), tr("Bağlantı")))
        self.top_remotes = _count_table((tr("Uzak adres"), tr("Bağlantı")))
        row.addLayout(_pair(tr("En çok bağlantı açan uygulamalar"), self.top_processes), 1)
        row.addLayout(_pair(tr("En çok bağlanılan uzak adresler"), self.top_remotes), 1)
        self.talkers_card.add_layout(row)
        self.talkers_note = Text("", "caption", wrap=True)
        self.talkers_card.add(self.talkers_note)
        self.body.addWidget(self.talkers_card)

        self.usage_card = Card(tr("Günlük kullanım (son 30 gün)"))
        self.usage_total = Text("-", "caption", wrap=True)
        self.usage_card.add(self.usage_total)
        self.usage_chart = BarChart(PALETTE.primary, 170)
        self.usage_card.add(self.usage_chart)
        self.body.addWidget(self.usage_card)

        self.iface_card = Card(tr("Ağ arayüzleri"))
        self.table = DataTable(IFACE_COLUMNS, mono_columns=(2, 3, 4, 5, 6, 7, 8, 9, 10),
                               stretch_column=5)
        self.table.setMinimumHeight(190)
        self.iface_card.add(self.table)
        self.body.addWidget(self.iface_card)
        self.body.addStretch(1)

        self._timer = QTimer(self)
        self._timer.setInterval(INSIGHTS_EVERY_MS)
        self._timer.timeout.connect(self.refresh_interfaces)
        self._timer.timeout.connect(self.refresh_insights)
        self._latency_timer = QTimer(self)
        self._latency_timer.setInterval(LATENCY_EVERY_MS)
        self._latency_timer.timeout.connect(self.refresh_latency)

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802
        super().showEvent(event)
        self.sampler.start()
        self.packet_sampler.start()
        self.refresh_interfaces()
        self.refresh_insights()
        self.refresh_latency()
        self._timer.start()
        self._latency_timer.start()

    def hideEvent(self, event: QHideEvent) -> None:  # noqa: N802
        super().hideEvent(event)
        self._timer.stop()
        self._latency_timer.stop()
        self.sampler.stop()
        self.packet_sampler.stop()

    def set_history(self, seconds: int) -> None:
        self.chart.set_history(seconds)
        self.packet_chart.set_history(seconds)

    def set_latency_target(self, target: str) -> None:
        if target != self.latency_target:
            self.latency_target = target
            if self.isVisible():
                self.refresh_latency()

    def refresh_interfaces(self) -> None:
        self._task = run_in_background(self._provider.interfaces, self._on_interfaces,
                                       self._on_interfaces_failed)

    def _on_interfaces_failed(self, exc: Exception) -> None:
        if shiboken6.isValid(self):
            self.iface_meta.setText(tr("Okunamadı: {exc}", exc=exc))

    def _on_interfaces(self, ifaces: list[InterfaceInfo]) -> None:
        if not shiboken6.isValid(self):
            return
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
                         i.mac or "-", format_bytes(i.bytes_sent), format_bytes(i.bytes_recv),
                         f"{i.errin} / {i.errout}", f"{i.dropin} / {i.dropout}"])
            statuses[(r, 1)] = Status.SUCCESS if i.is_up else Status.MUTED
            if i.errin or i.errout:
                statuses[(r, 9)] = Status.WARNING
            if i.dropin or i.dropout:
                statuses[(r, 10)] = Status.WARNING
        self.table.set_rows(rows, statuses, keys=[i.name for i in ifaces])
        self.table.setFixedHeight(min(320, 44 + 36 * max(1, len(rows))))
        self._update_iface_meta()
        self._update_errors()

    def _selected_iface(self) -> InterfaceInfo | None:
        name = self.interface.currentText()
        return next((i for i in self._ifaces if i.name == name), None)

    def _update_errors(self) -> None:
        sel = self._selected_iface()
        group = [sel] if sel is not None else self._ifaces
        errors = sum(i.errin + i.errout for i in group)
        drops = sum(i.dropin + i.dropout for i in group)
        self.errors.set_value(f"{errors} / {drops}",
                              Status.WARNING if errors or drops else Status.SUCCESS,
                              tr("Hata / düşen  ·  açılıştan beri"))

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
        iface = None if name == ALL else name
        self.sampler.set_source(self._provider.traffic(iface))
        self.packet_sampler.set_source(self._provider.packets(iface))
        self._update_iface_meta()
        self._update_errors()
        if self.table.select_key(name) is False:
            self.table.clearSelection()

    def _on_unit(self, index: int) -> None:
        self.chart.setVisible(index == 0)
        self.packet_chart.setVisible(index == 1)

    def _on_sample(self, up: float, down: float) -> None:
        self.upload.set_value(format_rate(up), Status.INFO if up else Status.NEUTRAL)
        self.download.set_value(format_rate(down), Status.ACCENT if down else Status.NEUTRAL)
        packets = self.packet_sampler
        if packets.samples:
            self.upload.caption.setText(format_packet_rate(float(packets.up[-1])))
            self.download.caption.setText(format_packet_rate(float(packets.down[-1])))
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

    def _blocked_window(self) -> tuple[int, int]:
        index = max(0, self.blocked_window.currentIndex())
        _, window, bucket = BLOCKED_WINDOWS[index]
        return window, bucket

    def refresh_insights(self) -> None:
        if self._insight_busy:
            return
        self._insight_busy = True
        window, bucket = self._blocked_window()
        provider = self._provider

        def work() -> tuple[BlockedSummary, TopTalkers, list[DailyUsage]]:
            return (provider.blocked(window, bucket), provider.talkers(),
                    provider.usage(USAGE_DAYS))

        def done(result: tuple[BlockedSummary, TopTalkers, list[DailyUsage]]) -> None:
            if not shiboken6.isValid(self):
                return
            self._insight_busy = False
            self.show_blocked(result[0])
            self.show_talkers(result[1])
            self.show_usage(result[2])

        def fail(exc: Exception) -> None:
            if not shiboken6.isValid(self):
                return
            self._insight_busy = False
            self.blocked_total.setText(tr("Okunamadı: {exc}", exc=exc))

        self._insight_task = run_in_background(work, done, fail)

    def show_blocked(self, s: BlockedSummary) -> None:
        now = datetime.now()
        n = len(s.buckets)
        labels = []
        for i in range(n):
            t = now - timedelta(seconds=(n - 1 - i) * s.bucket_seconds)
            labels.append(t.strftime("%H:%M") if s.bucket_seconds < 3600 else t.strftime("%H:00"))
        self.blocked_chart.set_data(s.buckets, labels, lambda v: f"{v:.0f}",
                                    label_every=10 if n > 30 else 4)
        if s.total:
            self.blocked_total.setText(tr("Bu sürede {n} bağlantı engellendi.", n=s.total))
        else:
            self.blocked_total.setText(
                tr("Bu sürede engellenen bağlantı yok. Engellenen bağlantılar görünmüyorsa "
                   "Olaylar sayfasından otomatik okumayı kurun."))
        self.top_addresses.set_rows([[a, str(c)] for a, c in s.top_addresses])
        self.top_ports.set_rows([[p, str(c)] for p, c in s.top_ports])

    def show_talkers(self, t: TopTalkers) -> None:
        self.top_processes.set_rows([[p, str(c)] for p, c in t.processes])
        self.top_remotes.set_rows([[a, str(c)] for a, c in t.remotes])
        text = tr("Şu anda uzak adrese bağlı {n} bağlantı var. Uygulama başına veri miktarı "
                  "işletim sistemi tarafından verilmediği için bağlantı sayısı gösterilir.",
                  n=t.total)
        self.talkers_note.setText(f"{text} {t.note}".strip())

    def show_usage(self, days: list[DailyUsage]) -> None:
        if not days:
            return
        labels = [d.day.strftime("%d.%m") for d in days]
        self.usage_chart.set_data([d.total for d in days], labels,
                                  lambda v: format_bytes(int(v)), label_every=5)
        today = days[-1]
        month = [d for d in days if (d.day.year, d.day.month) == (today.day.year,
                                                                   today.day.month)]
        self.today_usage.set_value(format_bytes(today.total), Status.NEUTRAL,
                                   tr("↓ {v0}  ↑ {v1}", v0=format_bytes(today.recv),
                                      v1=format_bytes(today.sent)))
        self.usage_total.setText(
            tr("Bu ay: {month}  ·  30 gün: {total}  ·  Batcave açıkken ölçülür; geri dönüş "
               "arayüzü sayılmaz.", month=format_bytes(sum(d.total for d in month)),
               total=format_bytes(sum(d.total for d in days))))

    def refresh_latency(self) -> None:
        if self._latency_busy:
            return
        self._latency_busy = True
        target = self.latency_target
        provider = self._provider

        def done(result: tuple[LatencyResult, LatencyResult]) -> None:
            if not shiboken6.isValid(self):
                return
            self._latency_busy = False
            self.show_latency(*result)

        def fail(exc: Exception) -> None:
            if not shiboken6.isValid(self):
                return
            self._latency_busy = False
            self.show_latency(LatencyResult("", None, str(exc)),
                              LatencyResult(target, None, str(exc)))

        self._latency_task = run_in_background(lambda: provider.latency(target), done, fail)

    def show_latency(self, gateway: LatencyResult, internet: LatencyResult) -> None:
        for card, r in ((self.gateway_ping, gateway), (self.internet_ping, internet)):
            caption = r.target if r.ok else (f"{r.target}  ·  {r.error}" if r.target
                                             else r.error)
            card.set_value(latency_text(r), latency_status(r), caption)

    def _export_dialog(self) -> None:
        default = f"batcave-trafik-{datetime.now():%Y%m%d-%H%M}.csv"
        path, _ = QFileDialog.getSaveFileName(self, tr("Trafik geçmişini dışa aktar"),
                                              str(Path.home() / default), tr("CSV (*.csv)"))
        if path:
            self.export_to(Path(path))

    def export_to(self, path: Path) -> int:
        try:
            n = export_history_csv(path, self.sampler, self.packet_sampler)
        except OSError as exc:
            self.notify.emit(tr("Dışa aktarılamadı"), str(exc), Status.DANGER)
            return -1
        self.notify.emit(tr("Trafik geçmişi dışa aktarıldı"),
                         tr("{n} satır: {path}", n=n, path=path), Status.SUCCESS)
        return n
