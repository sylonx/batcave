"""Dashboard: ana kontrol merkezi (Design Phase 3, ürün Phase 7).

Yerlesim (genis, >= 1100 px içerik):
    [Firewall durumu] [Aktif bağlantı] [Engellenen] [İzin verilen]
    [Ağ trafiği (pyqtgraph)  ..........] [Kural ozeti      ]
    [Son güvenlik olayları  ...........] [Sistem bilgisi   ]
Dar (< 1100 px): kartlar 2x2, diğer bolumler alt alta.

Veriler ``DashboardProvider`` uzerinden gelir (demo veya canli). Firewall
durumunu okumak Linux'ta parola istedigi için otomatik yuklenmez; kullanıcı
"Durumu kontrol et" der. Bu ekranda firewall acip kapatan bir kontrol YOKTUR.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import Any

from PySide6.QtCore import QTimer, Signal
from PySide6.QtGui import QResizeEvent
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QVBoxLayout, QWidget

from batcave.backends.windows_security_center import SecurityProduct
from batcave.gui.components.buttons import Button
from batcave.gui.components.cards import Card, StatCard
from batcave.gui.components.charts import SplitBar, TrafficChart, TrafficSampler
from batcave.gui.components.lists import EventList, EventRow, KeyValueList
from batcave.gui.components.panels import Banner
from batcave.gui.components.states import StatefulView, ViewState
from batcave.gui.components.status import Badge
from batcave.gui.components.text import Text
from batcave.gui.data.dashboard import (
    Counters,
    DashboardProvider,
    EventItem,
    EventKind,
    LiveDashboardProvider,
    RuleSummary,
)
from batcave.gui.data.events import EventsProvider, to_event_item
from batcave.gui.formatting import format_count, format_relative
from batcave.gui.pages.common import Page
from batcave.gui.themes import SPACING, Status
from batcave.gui.workers import Task, run_in_background
from batcave.i18n import tr
from batcave.models.firewall import FirewallRule, FirewallStatus, SupportLevel
from batcave.services.firewall_manager import FirewallManager

WIDE_BREAKPOINT = 1100
COUNTER_REFRESH_MS = 5000

_EVENT_STYLE: dict[EventKind, tuple[str, Status, str]] = {
    EventKind.BLOCKED: ("shield-alert", Status.DANGER, tr("ENGELLENDİ")),
    EventKind.ALLOWED: ("circle-check", Status.SUCCESS, tr("İZİN")),
    EventKind.RULE_CHANGE: ("pencil", Status.ACCENT, tr("KURAL")),
    EventKind.FIREWALL_STATUS: ("shield", Status.WARNING, "FIREWALL"),
    EventKind.APPLICATION: ("app-window", Status.INFO, tr("UYGULAMA")),
    EventKind.SYSTEM: ("info", Status.INFO, tr("SİSTEM")),
}
_LEVEL = {
    SupportLevel.SUPPORTED: (tr("Var"), Status.SUCCESS),
    SupportLevel.PARTIAL: (tr("Kısmen"), Status.WARNING),
    SupportLevel.UNSUPPORTED: (tr("Yok"), Status.DANGER),
}


# ---- kartlar -----------------------------------------------------------------------------


class FirewallStatusCard(StatCard):
    """Durum: kontrol edilmedi / kontrol ediliyor / aktif / pasif / okunamadı."""

    def __init__(self) -> None:
        super().__init__(tr("Firewall"), "shield", "-")
        self.check_button = Button(tr("Kontrol et"), "ghost", "refresh-cw")
        self.check_button.setToolTip(tr("Firewall durumunu yeniden oku"))
        self.header.addWidget(self.check_button)

    def show_unknown(self, needs_prompt: bool) -> None:
        self._icon_name = "shield"
        self.set_value(tr("Kontrol edilmedi"), Status.MUTED,
                       tr("Okumak için yönetici parolası istenir.") if needs_prompt else "")
        self.check_button.setEnabled(True)

    def show_loading(self) -> None:
        self.set_value(tr("Kontrol ediliyor..."), Status.MUTED, "")
        self.check_button.setEnabled(False)

    def show_status(self, status: FirewallStatus) -> None:
        self.check_button.setEnabled(True)
        if status.active:
            self._icon_name = "shield-check"
            self.set_value(tr("Aktif"), Status.SUCCESS, _status_caption(status))
        else:
            self._icon_name = "shield-off"
            self.set_value(tr("Pasif"), Status.DANGER, _status_caption(status))

    def show_error(self, message: str) -> None:
        self._icon_name = "shield-alert"
        self.check_button.setEnabled(True)
        self.set_value(tr("Okunamadı"), Status.WARNING, message)


def _status_caption(status: FirewallStatus) -> str:
    if status.profiles:
        active = [p for p in status.profiles if p.active]
        if active:
            return tr("Aktif profil: {names}", names=", ".join(p.name for p in active))
    return status.summary


class RuleSummaryCard(Card):
    navigate = Signal()

    def __init__(self) -> None:
        super().__init__(tr("Firewall kuralları"))
        self.manage = Button(tr("Kuralları yönet"), "ghost")
        self.manage.clicked.connect(self.navigate.emit)
        self.header.addWidget(self.manage)

        content = QWidget()
        content.setProperty("surface", "transparent")
        col = KeyValueList()
        self.total = Text("-", "metric")
        self.total_caption = Text(tr("toplam kural"), "caption")
        self.split = SplitBar()
        legend = QHBoxLayout()
        self.allow_badge = Badge(tr("İZİN 0"), Status.SUCCESS)
        self.block_badge = Badge(tr("ENGEL 0"), Status.DANGER)
        legend.addWidget(self.allow_badge)
        legend.addWidget(self.block_badge)
        legend.addStretch(1)
        self.details = col
        lay = QVBoxLayout(content)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(SPACING.sm)
        head = QHBoxLayout()
        head.addWidget(self.total)
        head.addWidget(self.total_caption)
        head.addStretch(1)
        lay.addLayout(head)
        lay.addWidget(self.split)
        lay.addLayout(legend)
        lay.addSpacing(SPACING.xs)
        lay.addWidget(col)
        lay.addStretch(1)

        self.view = StatefulView(content, tr("Kurallar henüz okunmadı"),
                                 tr("Firewall durumu kontrol edildiğinde özet burada görünür."))
        self.add(self.view, 1)
        self.view.set_state(ViewState.EMPTY)

    def show_summary(self, s: RuleSummary) -> None:
        self.total.setText(format_count(s.total))
        self.split.set_values(s.allow, s.block)
        self.allow_badge.setText(tr("İZİN {allow}", allow=s.allow))
        self.block_badge.setText(tr("ENGEL {block}", block=s.block))
        self.details.set_rows([
            (tr("Batcave kuralları"), format_count(s.managed)),
            (tr("Etkin / devre dışı"), f"{s.enabled} / {s.disabled}"),
            (tr("Gelen / giden"), f"{s.inbound} / {s.outbound}"),
        ])
        self.view.set_state(ViewState.CONTENT)


class EventsCard(Card):
    navigate = Signal()

    def __init__(self, empty_message: str) -> None:
        super().__init__(tr("Son güvenlik olayları"))
        self.all = Button(tr("Tümünü gör"), "ghost")
        self.all.clicked.connect(self.navigate.emit)
        self.header.addWidget(self.all)
        self.list = EventList()
        self.view = StatefulView(self.list, tr("Henüz güvenlik olayı yok"), empty_message)
        self.add(self.view, 1)

    def show_events(self, events: list[EventItem]) -> None:
        if not events:
            self.view.set_state(ViewState.EMPTY)
            return
        rows = []
        for e in events:
            icon_name, status, badge = _EVENT_STYLE[e.kind]
            meta = " -> ".join(x for x in (e.source, e.destination) if x)
            if e.protocol:
                meta = f"{meta}  {e.protocol}" if meta else e.protocol
            rows.append(EventRow(icon_name, status, e.title, meta, format_relative(e.time),
                                 badge))
        self.list.set_items(rows)
        self.view.set_state(ViewState.CONTENT)


class SystemInfoCard(Card):
    def __init__(self) -> None:
        super().__init__(tr("Sistem bilgisi"))
        self.info = KeyValueList()
        self.add(self.info)
        self.add(Text(tr("Platform yetenekleri"), "label"))
        self.caps = QGridLayout()
        self.caps.setHorizontalSpacing(SPACING.sm)
        self.caps.setVerticalSpacing(SPACING.xs)
        self.caps.setColumnStretch(0, 1)
        self.layout_.addLayout(self.caps)
        self.cap_badges: list[Badge] = []
        row = QHBoxLayout()
        self.elev_button = Button(tr("Yetki yükseltmeyi test et"), "ghost", "shield-check")
        self.elev_button.setToolTip(
            tr("Zararsız bir 'ping' işlemini yönetici/root olarak çalıştırır. Sistemi değiştirmez.")
        )
        row.addWidget(self.elev_button)
        row.addStretch(1)
        self.layout_.addSpacing(SPACING.xs)
        self.layout_.addLayout(row)
        self.elev_result = Text("", "secondary", wrap=True)
        self.elev_result.setVisible(False)
        self.add(self.elev_result)
        self.layout_.addStretch(1)

    def show_info(self, info: Any) -> None:
        self.info.set_rows(info.rows, mono_keys=(tr("Çekirdek / sürüm"), "Python"))
        for i, cap in enumerate(info.capabilities):
            text, status = _LEVEL[cap.level]
            label = Text(cap.label, "secondary")
            label.setToolTip(cap.note)
            badge = Badge(text, status)
            badge.setToolTip(cap.note)
            self.caps.addWidget(label, i, 0)
            self.caps.addWidget(badge, i, 1)
            self.cap_badges.append(badge)
        self.elev_button.setEnabled(info.elevation_supported)


# ---- sayfa -------------------------------------------------------------------------------


class DashboardPage(Page):
    navigate_requested = Signal(str)
    firewall_status_changed = Signal(object)
    #: Bugün engellenen sayısı arttı (artış miktarı); ilk okumada yayılmaz.
    blocked_increased = Signal(int)

    def __init__(self, manager: FirewallManager,
                 provider: DashboardProvider | None = None,
                 events: EventsProvider | None = None) -> None:
        super().__init__(tr("Genel Bakış"))
        self._provider: DashboardProvider = provider or LiveDashboardProvider(manager)
        # Verilirse "son olaylar" Security Events sayfasiyla ayni kaynaktan gelir.
        self._events = events
        self._tasks: list[Task] = []
        self._loaded_once = False
        self._last_blocked: int | None = None
        live = isinstance(self._provider, LiveDashboardProvider)

        self.status_card = FirewallStatusCard()
        self.status_card.check_button.clicked.connect(self.refresh_firewall)
        self.active_card = StatCard(tr("Aktif bağlantı"), "activity", "-",
                                    tr("Kurulmuş TCP bağlantıları"))
        self.blocked_card = StatCard(tr("Engellenen"), "shield-alert", "-", tr("Bugün"))
        self.allowed_card = StatCard(tr("İzin verilen"), "circle-check", "-", tr("Bugün"))

        self.sampler = TrafficSampler(self._provider.traffic, parent=self)
        self.traffic_card = TrafficChart(self.sampler)
        self.rules_card = RuleSummaryCard()
        self.rules_card.navigate.connect(lambda: self.navigate_requested.emit("rules"))
        if events is not None and not events.connection_events:
            empty = tr("Kural değişiklikleri ve uygulama olayları burada görünür.")
        elif live and events is None:
            empty = tr("Henüz kayıtlı olay yok.")
        else:
            empty = tr("Engellenen bağlantılar ve kural değişiklikleri burada görünür.")
        self.events_card = EventsCard(empty)
        self.events_card.navigate.connect(lambda: self.navigate_requested.emit("events"))
        self.system_card = SystemInfoCard()
        self.system_card.elev_button.clicked.connect(self._test_elevation)

        # Backward-compatible handles (tests / Phase 1 API)
        self.elev_button = self.system_card.elev_button
        self.elev_result = self.system_card.elev_result

        # Kaspersky vb. kendi firewall/web korumasını çalıştırıyorsa kurallar atlanabilir.
        self.security_banner = Banner(tr("Başka bir güvenlik yazılımı etkin"), "",
                                      Status.WARNING)
        self.security_banner.setVisible(False)
        self.body.addWidget(self.security_banner)

        self.grid = QGridLayout()
        self.grid.setSpacing(SPACING.lg)
        self.body.addLayout(self.grid)
        self.body.addStretch(1)
        self._wide: bool | None = None
        self._arrange(wide=True)

        self.system_card.show_info(self._provider.system_info())
        self.status_card.show_unknown(self._provider.status_requires_prompt)

        self._counter_timer = QTimer(self)
        self._counter_timer.setInterval(COUNTER_REFRESH_MS)
        self._counter_timer.timeout.connect(self.refresh_counters)

    # ---- yerlesim ------------------------------------------------------------------
    def _arrange(self, wide: bool) -> None:
        if wide == self._wide:
            return
        self._wide = wide
        stats = (self.status_card, self.active_card, self.blocked_card, self.allowed_card)
        for w in (*stats, self.traffic_card, self.rules_card, self.events_card,
                  self.system_card):
            self.grid.removeWidget(w)
        for r in range(6):
            self.grid.setRowStretch(r, 0)
        if wide:
            for i, c in enumerate(stats):
                self.grid.addWidget(c, 0, i * 3, 1, 3)
            self.grid.addWidget(self.traffic_card, 1, 0, 1, 8)
            self.grid.addWidget(self.rules_card, 1, 8, 1, 4)
            self.grid.addWidget(self.events_card, 2, 0, 1, 8)
            self.grid.addWidget(self.system_card, 2, 8, 1, 4)
        else:
            for i, c in enumerate(stats):
                self.grid.addWidget(c, i // 2, (i % 2) * 6, 1, 6)
            self.grid.addWidget(self.traffic_card, 2, 0, 1, 12)
            self.grid.addWidget(self.rules_card, 3, 0, 1, 6)
            self.grid.addWidget(self.system_card, 3, 6, 2, 6)
            self.grid.addWidget(self.events_card, 4, 0, 1, 6)
        for col in range(12):
            self.grid.setColumnStretch(col, 1)

    def resizeEvent(self, event: QResizeEvent) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._arrange(event.size().width() >= WIDE_BREAKPOINT)

    # ---- veri ----------------------------------------------------------------------
    def showEvent(self, event: Any) -> None:  # noqa: N802
        super().showEvent(event)
        self._counter_timer.start()
        if not self._loaded_once:
            self._loaded_once = True
            self.refresh_counters()
            self.refresh_events()
            self.refresh_security_products()
            if not self._provider.status_requires_prompt:
                self.refresh_firewall()

    def hideEvent(self, event: Any) -> None:  # noqa: N802
        super().hideEvent(event)
        self._counter_timer.stop()

    def _bg(self, fn: Any, done: Any, error: Any) -> None:
        task = run_in_background(fn, done, error)
        self._tasks = [t for t in self._tasks if t is not task][-8:] + [task]

    def refresh_firewall(self) -> None:
        self.status_card.show_loading()
        self.rules_card.view.set_state(ViewState.LOADING)
        self._bg(self._provider.firewall, self._on_firewall, self._on_firewall_error)

    def refresh_security_products(self) -> None:
        self._bg(self._provider.security_products, self._on_security_products,
                 self._on_security_products_error)

    def _on_security_products(self, products: list[SecurityProduct]) -> None:
        if not products:
            self.security_banner.setVisible(False)
            return
        names = ", ".join(p.name for p in products)
        if any(p.is_firewall for p in products):
            message = tr(
                "{names} kendi güvenlik duvarını çalıştırıyor. Bu ürün trafiği Windows "
                "Güvenlik Duvarı'ndan önce denetleyebildiği için Batcave kuralları atlanabilir "
                "veya etkisiz kalabilir. Bir kural beklendiği gibi engellemiyorsa bu ürünün "
                "güvenlik duvarı ve web koruması ayarlarını kontrol edin.", names=names)
        else:
            message = tr(
                "{names} Windows Güvenlik Merkezi'ne kayıtlı. Web ve ağ koruması trafiği "
                "kendisi denetleyebildiği için Batcave kuralları beklendiği gibi "
                "çalışmayabilir. Bir kural engellemiyorsa bu ürünün web koruması "
                "ayarlarını kontrol edin.", names=names)
        self.security_banner.set_content(tr("Başka bir güvenlik yazılımı etkin"), message,
                                         Status.WARNING)
        self.security_banner.setVisible(True)

    def _on_security_products_error(self, exc: Exception) -> None:
        # Beklenmeyen hata: gizleme, sebebini göster.
        self.security_banner.set_content(tr("Güvenlik yazılımları denetlenemedi"), str(exc),
                                         Status.INFO)
        self.security_banner.setVisible(True)

    def _on_firewall(self, data: tuple[FirewallStatus, RuleSummary]) -> None:
        status, summary = data
        self.status_card.show_status(status)
        self.rules_card.show_summary(summary)
        self.firewall_status_changed.emit(status)

    def _on_firewall_error(self, exc: Exception) -> None:
        self.status_card.show_error(str(exc))
        self.rules_card.view.set_state(ViewState.ERROR, str(exc))

    def refresh_counters(self) -> None:
        source = self._events

        def load() -> Counters:
            c = self._provider.counters()
            if source is None or not source.connection_events:
                return c
            # Engellenen / izin verilen sayıları Security Events ile aynı kaynaktan.
            today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
            counter = getattr(source, "counts_since", None)
            if counter is not None:
                n = counter(today)
                return replace(c, blocked_today=n.get(EventKind.BLOCKED, 0),
                               allowed_today=n.get(EventKind.ALLOWED, 0))
            evs = [e for e in source.events() if e.time >= today]
            return replace(c, blocked_today=sum(e.kind is EventKind.BLOCKED for e in evs),
                           allowed_today=sum(e.kind is EventKind.ALLOWED for e in evs))

        self._bg(load, self._on_counters, lambda e: None)

    def _on_counters(self, c: Counters) -> None:
        if c.blocked_today is not None:
            previous, self._last_blocked = self._last_blocked, c.blocked_today
            if previous is not None and c.blocked_today > previous:
                self.blocked_increased.emit(c.blocked_today - previous)
        self.active_card.set_value(format_count(c.active_connections),
                                   caption=tr("Kurulmuş TCP bağlantıları")
                                   if c.active_connections is not None else tr("Okunamadı"))
        for card, value in ((self.blocked_card, c.blocked_today),
                            (self.allowed_card, c.allowed_today)):
            if value is None:
                card.set_value("-", Status.MUTED, tr("Bağlantı günlüğü yok"))
            else:
                card.set_value(format_count(value),
                               Status.DANGER if card is self.blocked_card and value
                               else Status.NEUTRAL, tr("Bugün"))

    def refresh_events(self) -> None:
        self.events_card.view.set_state(ViewState.LOADING)
        source = self._events

        def load() -> list[EventItem]:
            if source is None:
                return self._provider.recent_events(6)
            latest = sorted(source.events(), key=lambda e: e.time, reverse=True)[:6]
            return [to_event_item(e) for e in latest]

        self._bg(load, self.events_card.show_events,
                 lambda e: self.events_card.view.set_state(ViewState.ERROR, str(e)))

    def show_rules(self, status: FirewallStatus, rules: list[FirewallRule]) -> None:
        """Firewall Rules sayfasinin okudugu veriyi gösterir (ikinci parola istemi acmaz)."""
        self.status_card.show_status(status)
        self.rules_card.show_summary(RuleSummary.from_rules(rules))

    def set_refresh_interval(self, ms: int) -> None:
        self._counter_timer.setInterval(max(ms, 1000))

    def _test_elevation(self) -> None:
        self.elev_button.setEnabled(False)
        self.elev_result.setVisible(True)
        self.elev_result.setText(tr("Yetki isteniyor... (parola/UAC penceresini kontrol edin)"))
        self._bg(self._provider.test_elevation, self._on_elev_done, self._on_elev_error)

    def _on_elev_done(self, privilege: str) -> None:
        self.elev_button.setEnabled(True)
        self.elev_result.setText(tr("Başarılı. Yardımcı süreç yetkisi: {privilege}",
                                    privilege=privilege))

    def _on_elev_error(self, exc: Exception) -> None:
        self.elev_button.setEnabled(True)
        self.elev_result.setText(tr("Başarısız: {exc}", exc=exc))

