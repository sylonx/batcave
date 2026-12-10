"""Ana pencere: Sidebar | (Header / Main Content Area).

    +-----------+---------------------------------------------+
    |  Logo     |  Sayfa basligi          [durum] | (zil) (k) |  64 px
    |  Menü     +---------------------------------------------+
    |  ...      |                                             |
    |           |   Sayfa icerigi (32/24 px kenar boslugu)    |
    |  Ayarlar  |                                             |
    |  Hakkında |                                             |
    |  [<<]     |                                             |
    +-----------+---------------------------------------------+
      232/64 px
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication, QKeySequence, QResizeEvent, QShortcut
from PySide6.QtWidgets import QHBoxLayout, QMainWindow, QVBoxLayout, QWidget

from batcave import __app_name__, __version__
from batcave.core.privileges import PrivilegeLevel
from batcave.gui.branding import app_icon
from batcave.gui.components.content import ContentArea
from batcave.gui.components.header import Header
from batcave.gui.components.notifications import NotificationCenter, ToastManager
from batcave.gui.components.sidebar import Sidebar
from batcave.gui.data.dashboard import DashboardProvider
from batcave.gui.data.providers import PageProviders
from batcave.gui.data.rules import BootHookProvider
from batcave.gui.navigation import NAV_ITEMS, index_of
from batcave.gui.pages.about import AboutPage
from batcave.gui.pages.applications import ApplicationsPage
from batcave.gui.pages.common import Page
from batcave.gui.pages.connections import ConnectionsPage
from batcave.gui.pages.dashboard import DashboardPage
from batcave.gui.pages.events import EventsPage
from batcave.gui.pages.firewall_rules import FirewallRulesPage
from batcave.gui.pages.monitor import MonitorPage
from batcave.gui.pages.settings import SettingsPage
from batcave.gui.themes import SIZES, Status
from batcave.i18n import tr
from batcave.models.firewall import FirewallRule, FirewallStatus
from batcave.services.firewall_manager import FirewallManager

# Bu genisligin altinda sidebar otomatik daralir (kullanici elle acmadiysa).
AUTO_COLLAPSE_WIDTH = 1180

_PRIVILEGE_TEXT = {
    PrivilegeLevel.STANDARD: tr("Standart kullanıcı"),
    PrivilegeLevel.ELEVATED: tr("Yönetici / root (önerilmez)"),
    PrivilegeLevel.UNKNOWN: tr("Yetki durumu bilinmiyor"),
}


class MainWindow(QMainWindow):
    def __init__(self, manager: FirewallManager,
                 dashboard_provider: DashboardProvider | None = None,
                 providers: PageProviders | None = None) -> None:
        super().__init__()
        self._firewall_active: bool | None = None
        self._manager = manager
        if providers is None:
            providers = PageProviders.live(manager, dashboard=dashboard_provider)
        self.providers = providers
        self.setWindowTitle(f"{__app_name__} {__version__}")
        self.setWindowIcon(app_icon())
        self.setMinimumSize(SIZES.window_min_w, SIZES.window_min_h)
        self._apply_default_size()

        self.toasts = ToastManager(self)
        self.notifications = NotificationCenter(self.toasts, self)

        self.sidebar = Sidebar()
        self.header = Header(self.notifications)
        self.content = ContentArea()

        self.dashboard = DashboardPage(manager, providers.dashboard, providers.events)
        self.rules_page = FirewallRulesPage(providers.rules)
        boot_hook = providers.rules if isinstance(providers.rules, BootHookProvider) else None
        self.settings_page = SettingsPage(providers.settings, boot_hook)
        interval = self.settings_page.current_refresh_interval()
        self.connections_page = ConnectionsPage(providers.connections, interval)
        self.applications_page = ApplicationsPage(providers.applications)
        self.events_page = EventsPage(providers.events)
        self.monitor_page = MonitorPage(providers.monitor)
        self.about_page = AboutPage(manager)
        pages: list[QWidget] = [
            self.dashboard,
            self.rules_page,
            self.connections_page,
            self.applications_page,
            self.events_page,
            self.monitor_page,
            self.settings_page,
            self.about_page,
        ]
        assert len(pages) == len(NAV_ITEMS)
        for page in pages:
            self.content.add_page(page)

        right = QWidget()
        right_col = QVBoxLayout(right)
        right_col.setContentsMargins(0, 0, 0, 0)
        right_col.setSpacing(0)
        right_col.addWidget(self.header)
        right_col.addWidget(self.content, 1)

        central = QWidget()
        row = QHBoxLayout(central)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        row.addWidget(self.sidebar)
        row.addWidget(right, 1)
        self.setCentralWidget(central)
        # Acilista klavye odagi ilk menu dugmesine dusmesin: odak halkasi ikinci bir
        # "secili" oge gibi gorunuyordu (Design Phase 6). Tab ile gezinme aynen calisir.
        central.setFocusPolicy(Qt.FocusPolicy.ClickFocus)
        central.setFocus()

        self.sidebar.page_selected.connect(self._on_page_selected)
        self.sidebar.collapsed_changed.connect(self._on_user_collapse)
        self.header.settings_requested.connect(lambda: self.navigate("settings"))
        self.header.about_requested.connect(lambda: self.navigate("about"))
        self.dashboard.navigate_requested.connect(self.navigate)
        self.dashboard.firewall_status_changed.connect(self._on_firewall_status)
        for page in (self.rules_page, self.applications_page, self.events_page,
                     self.settings_page):
            page.notify.connect(self._notify)
        self.connections_page.create_rule_requested.connect(self._create_rule_from)
        self.settings_page.saved.connect(self._on_settings_saved)
        self.dashboard.set_refresh_interval(interval)
        self.rules_page.rules_changed.connect(self._on_rules_changed)
        self.rules_page.rule_event.connect(self._on_rule_event)
        self.applications_page.access_changed.connect(self._on_app_access_changed)
        self._auto_collapsed = False
        self._user_collapsed = False
        self._setting_auto = False
        self._install_shortcuts()
        self._init_status()
        self.sidebar.select(0)

    # ---- navigasyon -----------------------------------------------------------------
    def navigate(self, key: str) -> None:
        self.sidebar.select(index_of(key))

    def _on_page_selected(self, index: int) -> None:
        self.content.show_page(index)
        item = NAV_ITEMS[index]
        page = self.content.page_at(index)
        desc = page.page_description if isinstance(page, Page) and page.page_description \
            else item.description
        self.header.set_page(item.title, desc)

    def _install_shortcuts(self) -> None:
        for i in range(len(NAV_ITEMS)):
            sc = QShortcut(QKeySequence(f"Ctrl+{i + 1}"), self)
            sc.activated.connect(lambda i=i: self.sidebar.select(i))
        toggle = QShortcut(QKeySequence("Ctrl+B"), self)
        toggle.activated.connect(lambda: self.sidebar.set_collapsed(not self.sidebar.collapsed))
        bindings = (
            (QKeySequence.StandardKey.Find, self.focus_search),
            (QKeySequence("F5"), self.refresh_current),
            (QKeySequence("Ctrl+R"), self.refresh_current),
            (QKeySequence("Ctrl+N"), self.new_rule),
            (QKeySequence(tr("Esc")), self.close_details),
        )
        for seq, fn in bindings:
            sc = QShortcut(seq, self)
            sc.activated.connect(fn)
        # Delete yalnizca kural tablosu odaktayken (yanlislikla silme olmasin; yine onay ister)
        delete = QShortcut(QKeySequence.StandardKey.Delete, self.rules_page.table)
        delete.setContext(Qt.ShortcutContext.WidgetShortcut)
        delete.activated.connect(self.rules_page.delete_selected)

    # ---- sayfalar arasi ---------------------------------------------------------------
    def _notify(self, title: str, message: str, status: object) -> None:
        self.notifications.notify(title, message,
                                  status if isinstance(status, Status) else Status.INFO)

    def _create_rule_from(self, draft: FirewallRule) -> None:
        """Baglantidan kural taslagi: Rules sayfasinda formu acar (uygulamadan önce onay)."""
        self.navigate("rules")
        self.rules_page.open_add_dialog(draft)

    def _on_settings_saved(self, values: dict[str, object]) -> None:
        interval = values.get("refresh_interval_ms")
        if isinstance(interval, int):
            self.connections_page.set_interval(interval)
            self.dashboard.set_refresh_interval(interval)
        days = values.get("log_retention_days")
        retention = getattr(self.providers.events, "apply_retention", None)
        if isinstance(days, int) and retention is not None:
            try:
                retention(days)
            except Exception as exc:  # noqa: BLE001 - kullanıcıya bildirilir
                self.notifications.notify(tr("Eski olaylar silinemedi"), str(exc), Status.WARNING)

    def _on_rules_changed(self, status: FirewallStatus, rules: list[FirewallRule]) -> None:
        self.dashboard.show_rules(status, rules)
        self._on_firewall_status(status)

    def _on_app_access_changed(self, title: str, app_name: str) -> None:
        from batcave.gui.data.dashboard import EventKind

        self.rules_page.mark_stale()
        self.record_event(EventKind.APPLICATION, title, action=tr("Erişim değiştirildi"),
                          rule=app_name)

    def _on_rule_event(self, title: str, rule_name: str) -> None:
        """Başarılı kural değişikliği olay kaydına yazılır; dashboard ve olaylar yenilenir."""
        from batcave.gui.data.dashboard import EventKind

        action = title.split(":", 1)[0].strip()
        kind = EventKind.SYSTEM if title.startswith(tr("Açılış servisi")) else EventKind.RULE_CHANGE
        self.record_event(kind, title, rule=rule_name, action=action)

    def record_event(self, kind: object, title: str, rule: str = "", action: str = "") -> None:
        from batcave.gui.data.dashboard import EventKind

        assert isinstance(kind, EventKind)
        try:
            self.providers.events.record(kind, title, rule, action)
        except Exception as exc:  # noqa: BLE001 - kayıt hatası kullanıcıya bildirilir
            self.notifications.notify(tr("Olay kaydedilemedi"), str(exc), Status.WARNING)
            return
        self.dashboard.refresh_events()
        if self.events_page.isVisible():
            self.events_page.refresh()

    # ---- klavye ---------------------------------------------------------------------
    def current_page(self) -> QWidget:
        return self.content.page_at(self.content.currentIndex())

    def focus_search(self) -> None:
        search = getattr(self.current_page(), "search", None)
        if search is not None:
            search.setFocus()
            search.selectAll()

    def refresh_current(self) -> None:
        page = self.current_page()
        if page is self.dashboard:
            self.dashboard.refresh_counters()
            self.dashboard.refresh_events()
            return
        for name in ("refresh", "refresh_interfaces", "reload"):
            fn = getattr(page, name, None)
            if callable(fn):
                fn()
                return

    def new_rule(self) -> None:
        self.navigate("rules")
        self.rules_page.open_add_dialog()

    def close_details(self) -> None:
        panel = getattr(self.current_page(), "details", None)
        if panel is not None and panel.isVisible():
            panel.close_panel()

    # ---- durum ----------------------------------------------------------------------
    def _init_status(self) -> None:
        """Yetki gerektirmeyen bilgilerden sistem durumu (pkexec/UAC istemi acmaz)."""
        ov = self._manager.overview()
        if not ov.availability.available:
            self.header.set_system_status(tr("{backend_name}: bulunamadı",
                                             backend_name=ov.backend_name), Status.DANGER,
                                          ov.availability.reason)
        elif ov.privilege is PrivilegeLevel.ELEVATED:
            self.header.set_system_status(tr("Yönetici olarak çalışıyor"), Status.WARNING,
                                          tr("GUI'nin yetkili çalışması gerekmez ve önerilmez."))
        else:
            self.header.set_system_status(f"{ov.backend_name} hazir", Status.SUCCESS,
                                          ov.platform.display_name)
        self.header.set_user_info(
            f"{ov.platform.display_name}  -  {_PRIVILEGE_TEXT[ov.privilege]}"
        )

    def _on_firewall_status(self, status: FirewallStatus) -> None:
        previous, self._firewall_active = self._firewall_active, status.active
        if previous is not None and previous != status.active:
            from batcave.gui.data.dashboard import EventKind

            self.record_event(
                EventKind.FIREWALL_STATUS,
                tr("Firewall etkinleşti") if status.active else tr("Firewall pasif duruma geçti"),
                action=tr("Durum değişti"))
        if status.active:
            self.header.set_system_status(tr("Firewall aktif"), Status.SUCCESS, status.summary)
        else:
            self.header.set_system_status(tr("Firewall pasif"), Status.DANGER, status.summary)

    # ---- pencere boyutu --------------------------------------------------------------
    def _apply_default_size(self) -> None:
        w, h = SIZES.window_default_w, SIZES.window_default_h
        screen = QGuiApplication.primaryScreen()
        if screen is not None:
            avail = screen.availableGeometry()
            w = min(w, int(avail.width() * 0.92))
            h = min(h, int(avail.height() * 0.92))
        self.resize(max(w, SIZES.window_min_w), max(h, SIZES.window_min_h))

    def _on_user_collapse(self, collapsed: bool) -> None:
        if not self._setting_auto:
            self._user_collapsed = collapsed
            self._auto_collapsed = False

    def resizeEvent(self, event: QResizeEvent) -> None:  # noqa: N802
        super().resizeEvent(event)
        narrow = event.size().width() < AUTO_COLLAPSE_WIDTH
        self._setting_auto = True
        try:
            if narrow and not self.sidebar.collapsed:
                self.sidebar.set_collapsed(True)
                self._auto_collapsed = True
            elif not narrow and self._auto_collapsed and not self._user_collapsed:
                self.sidebar.set_collapsed(False)
                self._auto_collapsed = False
        finally:
            self._setting_auto = False
