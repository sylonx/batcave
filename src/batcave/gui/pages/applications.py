"""Application Control sayfası: çalışan uygulamalar ve ağ erişimi.

Platform desteği sayfanın en üstünde açıkça belirtilir. Linux'ta (nftables)
program yoluna göre filtreleme yapılamadığı için erişim eylemleri devre dışıdır.
Windows'ta her değişiklik onay ister; uzak erişimi kesebilecek engellemeler ayrıca uyarılır.
"""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QFileInfo, Signal
from PySide6.QtGui import QIcon, QShowEvent
from PySide6.QtWidgets import QFileIconProvider, QHBoxLayout

from batcave.gui.components.buttons import Button, IconButton
from batcave.gui.components.dialogs import ConfirmDialog
from batcave.gui.components.inputs import Dropdown, SearchBar
from batcave.gui.components.panels import Banner, DetailPanel
from batcave.gui.components.states import StatefulView, ViewState
from batcave.gui.components.tables import DataTable
from batcave.gui.components.text import Text
from batcave.gui.components.toolbar import Toolbar
from batcave.gui.data.applications import (
    ACCESS_TR,
    AccessResult,
    AppAccess,
    AppInfo,
    ApplicationsProvider,
    risk_warning,
)
from batcave.gui.icons import icon
from batcave.gui.pages.common import Page
from batcave.gui.text import search_key
from batcave.gui.themes import SPACING, Status
from batcave.gui.workers import Task, run_in_background
from batcave.i18n import tr

COLUMNS = (tr("Uygulama"), tr("Çalıştırılabilir dosya yolu"), tr("Ağ erişimi"), tr("Kural bilgisi"),
           tr("Süreç"), tr("Bağlantı"))
_ACCESS_STATUS = {AppAccess.ALLOWED: Status.SUCCESS, AppAccess.BLOCKED: Status.DANGER,
                  AppAccess.NO_RULE: Status.MUTED}
_FILTERS = (tr("Tüm erişimler"), tr("İzinli"), tr("Engelli"), tr("Kural yok"))
_SCOPES = (tr("Tüm uygulamalar"), tr("Çalışanlar"), tr("Ağ kullananlar"), tr("Kuralı olanlar"))
INBOUND_ALLOW_NOTE = tr("İzin, giden ve gelen bağlantıları kapsar: uygulama bu bilgisayarda "
                      "dinlediği portlardan dışarıdan bağlantı kabul edebilir. Yalnızca "
                      "güvendiğiniz uygulamalar için kullanın.")


class ApplicationsPage(Page):
    notify = Signal(str, str, object)
    #: (olay başlığı, uygulama adı) - başarılı erişim değişikliği (olay kaydına ve kural
    #: listesine yansır)
    access_changed = Signal(str, str)

    def __init__(self, provider: ApplicationsProvider) -> None:
        super().__init__(tr("Uygulama Denetimi"))
        self._provider = provider
        self._apps: list[AppInfo] = []
        self._task: Task | None = None
        self._loaded = False
        self._icon_provider = QFileIconProvider()
        self._icon_cache: dict[str, QIcon] = {}

        if not provider.supported:
            title, status = tr("Bu platformda desteklenmiyor"), Status.WARNING
        elif not provider.can_modify:
            title, status = tr("Salt-okunur önizleme"), Status.INFO
        else:
            title, status = tr("Uygulama bazlı kurallar"), Status.INFO
        self.banner = Banner(title, provider.support_note, status)
        self.body.addWidget(self.banner)

        bar = Toolbar()
        self.search = SearchBar(tr("Uygulama adı veya yol ara..."))
        self.search.textChanged.connect(self._fill)
        bar.add_left(self.search, 1)
        self.access_filter = Dropdown(_FILTERS)
        self.access_filter.setMinimumWidth(150)
        self.access_filter.currentIndexChanged.connect(self._fill)
        self.scope_filter = Dropdown(_SCOPES)
        self.scope_filter.setMinimumWidth(150)
        self.scope_filter.currentIndexChanged.connect(self._fill)
        bar.add_filter(self.scope_filter)
        bar.add_filter(self.access_filter)
        self.refresh_button = IconButton("refresh-cw", tr("Listeyi yenile (F5)"))
        self.refresh_button.clicked.connect(self.refresh)
        bar.add_right(self.refresh_button)
        self.body.addWidget(bar)

        row = QHBoxLayout()
        row.setSpacing(SPACING.lg)
        self.table = DataTable(COLUMNS, mono_columns=(1, 4, 5), stretch_column=1)
        self.table.setMinimumHeight(360)
        self.table.itemSelectionChanged.connect(self._on_selection)
        self.view = StatefulView(self.table, tr("Uygulama bulunamadı"),
                                 tr("Şu an ağ kullanan veya kuralı olan uygulama yok."),
                                 on_retry=self.refresh)
        row.addWidget(self.view, 1)
        self.details = DetailPanel(tr("Uygulama"))
        self.allow_button = self.details.add_action(Button(tr("İzin ver"), "secondary",
                                                           "circle-check"))
        self.block_button = self.details.add_action(Button(tr("Engelle"), "danger", "ban"))
        self.clear_button = self.details.add_action(Button(tr("Kuralı kaldır"), "ghost",
                                                           "trash-2"))
        self.allow_button.clicked.connect(lambda: self._change(AppAccess.ALLOWED))
        self.block_button.clicked.connect(lambda: self._change(AppAccess.BLOCKED))
        self.clear_button.clicked.connect(lambda: self._change(AppAccess.NO_RULE))
        self.action_note = Text("", "caption", wrap=True)
        self.details.action_box.addWidget(self.action_note)
        self.details.closed.connect(self.table.clearSelection)
        row.addWidget(self.details)
        self.body.addLayout(row, 1)
        self.footer = Text("", "caption")
        self.body.addWidget(self.footer)
        self.view.set_state(ViewState.LOADING)

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802
        super().showEvent(event)
        if not self._loaded:
            self.refresh()

    def refresh(self) -> None:
        self.refresh_button.setEnabled(False)
        self._task = run_in_background(self._provider.applications, self._on_loaded,
                                       self._on_error)

    def _on_loaded(self, apps: list[AppInfo]) -> None:
        self._loaded = True
        self.refresh_button.setEnabled(True)
        self._apps = apps
        self._fill()

    def _on_error(self, exc: Exception) -> None:
        self.refresh_button.setEnabled(True)
        self.view.set_state(ViewState.ERROR, tr("Uygulamalar okunamadı: {exc}", exc=exc))

    def _app_icon(self, path: str) -> QIcon:
        cached = self._icon_cache.get(path)
        if cached is None:
            cached = icon("app-window")
            try:
                if Path(path).is_file():
                    sys_icon = self._icon_provider.icon(QFileInfo(path))
                    if not sys_icon.isNull():
                        cached = sys_icon
            except OSError:
                pass
            self._icon_cache[path] = cached
        return cached

    def visible_apps(self) -> list[AppInfo]:
        needle = search_key(self.search.text().strip())
        f = self.access_filter.currentIndex()
        wanted = (None, AppAccess.ALLOWED, AppAccess.BLOCKED, AppAccess.NO_RULE)[f]
        scope = self.scope_filter.currentIndex()
        out = []
        for a in self._apps:
            if wanted is not None and a.access is not wanted:
                continue
            if (scope == 1 and not a.running) or (scope == 2 and not a.connections) or (
                    scope == 3 and not a.rules):
                continue
            if needle and needle not in search_key(f"{a.name} {a.path} {' '.join(a.rules)}"):
                continue
            out.append(a)
        return out

    def _fill(self) -> None:
        if not self._loaded:
            return
        apps = self.visible_apps()
        self.table.set_rows(
            [[a.name, a.path, ACCESS_TR[a.access], a.rule_text, str(a.running),
              str(a.connections)] for a in apps],
            {(i, 2): _ACCESS_STATUS[a.access] for i, a in enumerate(apps)},
            keys=[a.path for a in apps],
            icons={(i, 0): self._app_icon(a.path) for i, a in enumerate(apps)},
        )
        self.view.set_state(ViewState.CONTENT if apps else ViewState.EMPTY)
        blocked = sum(a.access is AppAccess.BLOCKED for a in self._apps)
        running = sum(1 for a in self._apps if a.running)
        self.footer.setText(tr("{v0} uygulama gösteriliyor  ·  {running} çalışıyor  ·  {blocked} "
                               "engelli", v0=len(apps), running=running, blocked=blocked))
        if self.details.isVisible():
            self._on_selection()

    def selected(self) -> AppInfo | None:
        key = self.table.selected_key()
        return next((a for a in self._apps if a.path == key), None) if key else None

    def _on_selection(self) -> None:
        a = self.selected()
        if a is None:
            self.details.setVisible(False)
            return
        self.details.show_item(a.name, [
            (tr("Yol"), a.path),
            (tr("Ağ erişimi"), ACCESS_TR[a.access]),
            (tr("Kurallar"), ", ".join(a.rules) or tr("Yok")),
            (tr("Kural sahibi"), _owner(a)),
            (tr("Çalışan süreç"), str(a.running)),
            (tr("Aktif bağlantı"), str(a.connections)),
        ], mono_keys=(tr("Yol"),))
        can = self._provider.supported and self._provider.can_modify
        self.allow_button.setEnabled(can and a.access is not AppAccess.ALLOWED)
        self.block_button.setEnabled(can and a.access is not AppAccess.BLOCKED)
        self.clear_button.setEnabled(can and a.managed)
        if not self._provider.supported:
            self.action_note.setText(tr("Bu platformda uygulama bazlı kural oluşturulamaz."))
        elif not self._provider.can_modify:
            self.action_note.setText(tr("Erişim bu sürümde değiştirilemez."))
        elif a.system_block:
            self.action_note.setText(tr("Sistemde bu uygulamayı engelleyen bir kural var; "
                                     "engelleme izinden önceliklidir."))
        else:
            self.action_note.setText("")
        self.action_note.setVisible(bool(self.action_note.text()))

    def _change(self, access: AppAccess) -> None:
        a = self.selected()
        if a is None:
            return
        texts = {
            AppAccess.BLOCKED: (tr("Uygulama engellensin mi?"),
                                tr("{name} uygulamasının tüm ağ erişimi engellenecek.",
                                   name=a.name),
                                tr("Engelle"), True),
            AppAccess.ALLOWED: (tr("Uygulamaya izin verilsin mi?"),
                                tr("{name} uygulamasının ağ erişimine izin verilecek.",
                                   name=a.name),
                                tr("İzin ver"), False),
            AppAccess.NO_RULE: (tr("Uygulama kuralı kaldırılsın mı?"),
                                tr("{name} için Batcave kuralı silinecek; varsayılan politika "
                                   "geçerli olacak.", name=a.name), tr("Kaldır"), True),
        }
        title, message, verb, danger = texts[access]
        notes = [a.path]
        if access is AppAccess.ALLOWED:
            notes.append(INBOUND_ALLOW_NOTE)
        elif access is AppAccess.BLOCKED:
            notes.append(tr("Giden ve gelen tüm bağlantılar engellenir."))
            risk = risk_warning(a, access)
            if risk:
                notes.append(tr("UYARI: {warning}", warning=risk))
        if a.managed:
            notes.append(tr("Bu uygulamanın mevcut Batcave kuralları değiştirilecek."))
        confirm = ConfirmDialog(title, message, verb, danger=danger, details="\n\n".join(notes),
                                parent=self)

        def work() -> AccessResult:
            return self._provider.set_access(a, access)

        def done(result: AccessResult) -> None:
            self.notify.emit(tr("Uygulama erişimi güncellendi"),
                             f"{a.name}: {ACCESS_TR[access]}", Status.SUCCESS)
            for w in result.warnings:
                self.notify.emit(tr("Dikkat"), w, Status.WARNING)
            self.access_changed.emit(tr("Uygulama erişimi: {name} → {v0}", name=a.name,
                                        v0=ACCESS_TR[access]),
                                     a.name)
            self.refresh()

        def fail(exc: Exception) -> None:
            self.notify.emit(tr("Uygulama erişimi değiştirilemedi"), str(exc), Status.DANGER)

        confirm.accepted.connect(lambda: setattr(
            self, "_task", run_in_background(work, done, fail)))
        confirm.open()
        self.last_confirm = confirm


def _owner(a: AppInfo) -> str:
    if not a.rules:
        return "-"
    return tr("Batcave") if a.managed else tr("Sistem")
