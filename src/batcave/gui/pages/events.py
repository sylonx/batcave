"""Security Events sayfası: olay kaydı, kategoriler, arama, ayrıntı ve CSV dışa aktarma.

Engellenen/izin verilen bağlantılar firewall günlüğünden içe aktarılır (Linux: Batcave
kurallarının nft kaydı, Windows: pfirewall.log). Kaynak yoksa bu olaylar üretilmez.
"""

from __future__ import annotations

from datetime import datetime, time, timedelta
from pathlib import Path

from PySide6.QtCore import QDate, Signal
from PySide6.QtGui import QShowEvent
from PySide6.QtWidgets import QDateEdit, QFileDialog, QHBoxLayout

from batcave.gui.components.buttons import Button, IconButton
from batcave.gui.components.dialogs import ConfirmDialog
from batcave.gui.components.inputs import Dropdown, SearchBar
from batcave.gui.components.panels import Banner, DetailPanel
from batcave.gui.components.states import StatefulView, ViewState
from batcave.gui.components.tables import DataTable
from batcave.gui.components.text import Text
from batcave.gui.components.toolbar import ChipGroup, Toolbar
from batcave.gui.data.dashboard import EventKind
from batcave.gui.data.events import (
    KIND_ICON,
    KIND_ORDER,
    KIND_SHORT,
    KIND_TR,
    EventsProvider,
    SecurityEvent,
    export_csv,
)
from batcave.gui.icons import icon
from batcave.gui.pages.common import Page
from batcave.gui.text import search_key
from batcave.gui.themes import SPACING, Status
from batcave.gui.workers import Task, run_in_background
from batcave.models.connection import ip_sort_key
from batcave.services.connection_log import ImportResult, LogSourceStatus

COLUMNS = ("Zaman", "Kategori", "İşlem", "Kaynak IP", "Hedef IP", "Port", "Protokol",
           "İlgili kural")
_COL = {name: i for i, name in enumerate(COLUMNS)}
KIND_STATUS = {EventKind.BLOCKED: Status.DANGER, EventKind.ALLOWED: Status.SUCCESS,
               EventKind.RULE_CHANGE: Status.ACCENT, EventKind.FIREWALL_STATUS: Status.WARNING,
               EventKind.APPLICATION: Status.INFO, EventKind.SYSTEM: Status.MUTED}
_NO_PORT = 1 << 20
RANGES = (("Son 1 saat", timedelta(hours=1)), ("Son 24 saat", timedelta(days=1)),
          ("Son 7 gün", timedelta(days=7)), ("Tüm kayıtlar", None), ("Özel aralık", None))
CUSTOM = len(RANGES) - 1


class EventsPage(Page):
    notify = Signal(str, str, object)

    def __init__(self, provider: EventsProvider) -> None:
        super().__init__("Güvenlik Olayları")
        self._provider = provider
        self._events: list[SecurityEvent] = []
        self._task: Task | None = None
        self._log_task: Task | None = None
        self._loaded = False
        self.log_status: LogSourceStatus | None = None

        if provider.note:
            self.body.addWidget(Banner("Kapsam", provider.note, Status.INFO))
        self._log = getattr(provider, "connection_log", None)
        self.log_banner = Banner("Bağlantı günlüğü", "", Status.INFO)
        self.import_button = Button("Günlüğü al", "secondary", "download")
        self.import_button.clicked.connect(lambda: self.import_log(privileged=True))
        self.enable_log_button = Button("Günlüğü aç...", "secondary", "scroll-text")
        self.enable_log_button.clicked.connect(self._confirm_enable_log)
        self.log_banner.add_action(self.enable_log_button)
        self.log_banner.add_action(self.import_button)
        self.log_banner.setVisible(False)
        self.body.addWidget(self.log_banner)
        if self._log is None:
            self.body.addWidget(Banner(
                "Bağlantı olayları yok",
                "Bu ortamda firewall bağlantı günlüğü okunamıyor; engellenen/izin verilen "
                "bağlantılar listelenmez (simüle edilmez).", Status.WARNING))

        bar = self.toolbar = Toolbar()
        self.search = SearchBar("Olay, IP, port, protokol veya kural ara...")
        self.search.textChanged.connect(self._fill)
        bar.add_left(self.search, 1)
        self.range = Dropdown([r[0] for r in RANGES])
        self.range.setCurrentIndex(2)
        self.range.setMinimumWidth(140)
        self.range.currentIndexChanged.connect(self._on_range)
        bar.add_filter(self.range)
        today = QDate.currentDate()
        self.date_from = QDateEdit(today.addDays(-7))
        self.date_to = QDateEdit(today)
        for d in (self.date_from, self.date_to):
            d.setCalendarPopup(True)
            d.setDisplayFormat("dd.MM.yyyy")
            d.setVisible(False)
            d.dateChanged.connect(self._fill)
            bar.add_filter(d)
        self.refresh_button = IconButton("refresh-cw", "Olayları yenile (F5)")
        self.refresh_button.clicked.connect(self.refresh)
        bar.add_right(self.refresh_button)
        self.export_button = Button("Dışa aktar (CSV)", "secondary", "file-down")
        self.export_button.clicked.connect(self._export_dialog)
        bar.add_right(self.export_button)
        self.body.addWidget(bar)

        self.chips = ChipGroup(["Tümü", *[KIND_SHORT[k] for k in KIND_ORDER]])
        self.chips.changed.connect(self._fill)
        self.body.addWidget(self.chips)

        row = QHBoxLayout()
        row.setSpacing(SPACING.lg)
        self.table = DataTable(COLUMNS, mono_columns=(0, 3, 4, 5), stretch_column=len(COLUMNS) - 1,
                               sort_column=0, descending=True)
        self.table.setMinimumHeight(360)
        self.table.itemSelectionChanged.connect(self._on_selection)
        empty_msg = ("Seçilen aralıkta ve filtrelerde olay yok." if provider.connection_events
                     else "Henüz kayıtlı olay yok.")
        self.view = StatefulView(self.table, "Olay bulunamadı", empty_msg,
                                 on_retry=self.refresh)
        row.addWidget(self.view, 1)
        self.details = DetailPanel("Olay ayrıntısı")
        self.details.closed.connect(self.table.clearSelection)
        row.addWidget(self.details)
        self.body.addLayout(row, 1)
        self.footer = Text("", "caption")
        self.body.addWidget(self.footer)
        self.view.set_state(ViewState.LOADING)

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802
        super().showEvent(event)
        self.refresh()

    def refresh(self) -> None:
        """Olayları yükler. Günlük yetki istemeden okunabiliyorsa önce yeni kayıtları alır."""
        self.refresh_button.setEnabled(False)
        log = self._log

        def work() -> tuple[list[SecurityEvent], LogSourceStatus | None, str]:
            status: LogSourceStatus | None = None
            error = ""
            if log is not None:
                status = log.status()
                if status.available and not status.needs_prompt:
                    try:
                        log.import_new(privileged=False)
                    except Exception as exc:  # noqa: BLE001 - kullanıcıya gösterilir
                        error = str(exc)
            return self._provider.events(), status, error

        self._task = run_in_background(work, self._on_loaded_all, self._on_error)

    def _on_loaded_all(self, data: tuple[list[SecurityEvent], LogSourceStatus | None,
                                         str]) -> None:
        events, status, error = data
        self._show_log_status(status)
        if error:
            self.notify.emit("Bağlantı günlüğü okunamadı", error, Status.WARNING)
        self._on_loaded(events)

    # ---- bağlantı günlüğü --------------------------------------------------------------
    def _show_log_status(self, status: LogSourceStatus | None) -> None:
        self.log_status = status
        if status is None or not status.available:
            self.log_banner.setVisible(False)
            return
        warn = status.logging_enabled is False
        self.log_banner.set_content(
            "Bağlantı günlüğü" + (" kapalı" if warn else ""), status.summary,
            Status.WARNING if warn else Status.INFO)
        self.enable_log_button.setVisible(status.can_toggle and status.logging_enabled
                                          is not True)
        self.import_button.setText("Günlüğü al (yetki istenir)" if status.needs_prompt
                                   else "Günlüğü al")
        self.log_banner.setVisible(True)

    def import_log(self, privileged: bool = True) -> None:
        log = self._log
        if log is None:
            return
        self.import_button.setEnabled(False)

        def done(result: ImportResult) -> None:
            self.import_button.setEnabled(True)
            if result.note and not result.read:
                self.notify.emit("Bağlantı günlüğü", result.note, Status.INFO)
            else:
                self.notify.emit("Bağlantı günlüğü alındı",
                                 f"{result.read} kayıt okundu, {result.added} yeni olay.",
                                 Status.SUCCESS)
            self.refresh()

        def fail(exc: Exception) -> None:
            self.import_button.setEnabled(True)
            self.notify.emit("Bağlantı günlüğü okunamadı", str(exc), Status.DANGER)

        self._log_task = run_in_background(lambda: log.import_new(privileged=privileged),
                                           done, fail)

    def _confirm_enable_log(self) -> None:
        log = self._log
        if log is None:
            return
        confirm = ConfirmDialog(
            "Windows Firewall günlüğü açılsın mı?",
            "Engellenen bağlantılar tüm profillerde pfirewall.log dosyasına yazılacak.",
            "Günlüğü aç",
            details=("Bu, Windows Firewall'un günlük ayarını değiştirir (netsh advfirewall). "
                     "Firewall kuralları ve profilleri değişmez. Yönetici onayı (UAC) istenir. "
                     "İzin verilen bağlantıları da kaydetmek günlüğü hızla büyütebilir; "
                     "bu yüzden yalnızca engellenenler açılır."),
            parent=self)

        def work() -> None:
            log.set_windows_logging(True, None)

        def done(_: object) -> None:
            self.notify.emit("Windows Firewall günlüğü açıldı",
                             "Engellenen bağlantılar kaydedilecek.", Status.SUCCESS)
            self.refresh()

        def fail(exc: Exception) -> None:
            self.notify.emit("Günlük açılamadı", str(exc), Status.DANGER)

        confirm.accepted.connect(lambda: setattr(
            self, "_log_task", run_in_background(work, done, fail)))
        confirm.open()
        self.last_confirm = confirm

    def _on_loaded(self, events: list[SecurityEvent]) -> None:
        self._loaded = True
        self.refresh_button.setEnabled(True)
        self._events = sorted(events, key=lambda e: e.time, reverse=True)
        self._fill()

    def _on_error(self, exc: Exception) -> None:
        self.refresh_button.setEnabled(True)
        self.view.set_state(ViewState.ERROR, f"Olaylar okunamadı: {exc}")

    def _on_range(self, index: int) -> None:
        custom = index == CUSTOM
        self.date_from.setVisible(custom)
        self.date_to.setVisible(custom)
        self.toolbar.relayout()
        self._fill()

    # ---- filtreleme --------------------------------------------------------------------
    def _bounds(self) -> tuple[datetime | None, datetime | None]:
        i = self.range.currentIndex()
        if i == CUSTOM:
            start = self.date_from.date().toPython()
            end = self.date_to.date().toPython()
            return (datetime.combine(start, time.min),  # type: ignore[arg-type]
                    datetime.combine(end, time.max))  # type: ignore[arg-type]
        delta = RANGES[i][1]
        return (datetime.now() - delta if delta else None), None

    def _in_range(self) -> list[SecurityEvent]:
        lo, hi = self._bounds()
        return [e for e in self._events
                if (lo is None or e.time >= lo) and (hi is None or e.time <= hi)]

    def visible_events(self) -> list[SecurityEvent]:
        needle = search_key(self.search.text().strip())
        chip = self.chips.value
        kind = KIND_ORDER[chip - 1] if chip > 0 else None
        return [e for e in self._in_range()
                if (kind is None or e.kind is kind)
                and (not needle or needle in search_key(" ".join(
                    (e.title, e.action, e.source, e.destination, e.port_text, e.protocol,
                     e.process, e.rule, KIND_SHORT[e.kind]))))]

    def _fill(self) -> None:
        if not self._loaded:
            return
        ranged = self._in_range()
        self.chips.set_label(0, f"Tümü  {len(ranged)}")
        for i, k in enumerate(KIND_ORDER, start=1):
            self.chips.set_label(i, f"{KIND_SHORT[k]}  {sum(e.kind is k for e in ranged)}")
        events = self.visible_events()
        sort_values: dict[tuple[int, int], object] = {}
        for i, e in enumerate(events):
            sort_values[(i, _COL["Zaman"])] = e.time.timestamp()
            sort_values[(i, _COL["Kaynak IP"])] = ip_sort_key(e.source)
            sort_values[(i, _COL["Hedef IP"])] = ip_sort_key(e.destination)
            sort_values[(i, _COL["Port"])] = e.port if e.port is not None else _NO_PORT
        self.table.set_rows(
            [[e.time.strftime("%d.%m.%Y %H:%M:%S"), KIND_SHORT[e.kind], e.action_text,
              e.source or "-", e.destination or "-", e.port_text or "-", e.protocol or "-",
              e.rule or "-"] for e in events],
            {(i, 1): KIND_STATUS[e.kind] for i, e in enumerate(events)},
            keys=[e.id for e in events],
            sort_values=sort_values,
            icons={(i, 1): icon(KIND_ICON[e.kind], KIND_STATUS[e.kind])
                   for i, e in enumerate(events)},
        )
        self.view.set_state(ViewState.CONTENT if events else ViewState.EMPTY)
        self.export_button.setEnabled(bool(events))
        self.footer.setText(f"{len(events)} olay gösteriliyor  ·  toplam {len(self._events)}")
        if self.details.isVisible():
            self._on_selection()

    def selected(self) -> SecurityEvent | None:
        key = self.table.selected_key()
        return next((e for e in self._events if e.id == key), None) if key is not None \
            else None

    def _on_selection(self) -> None:
        e = self.selected()
        if e is None:
            self.details.setVisible(False)
            return
        rows = [("Zaman", e.time.strftime("%d.%m.%Y %H:%M:%S")),
                ("Kategori", KIND_TR[e.kind]), ("İşlem", e.action_text)]
        rows += [(k, v) for k, v in (("Kaynak IP", e.source), ("Hedef IP", e.destination),
                                     ("Port", e.port_text), ("Protokol", e.protocol),
                                     ("Süreç", e.process), ("İlgili kural", e.rule)) if v]
        self.details.show_item(e.title, rows,
                               mono_keys=("Zaman", "Kaynak IP", "Hedef IP", "Port"),
                               subheading=e.detail)

    # ---- disa aktarma ------------------------------------------------------------------
    def _export_dialog(self) -> None:
        default = f"batcave-olaylar-{datetime.now():%Y%m%d-%H%M}.csv"
        path, _ = QFileDialog.getSaveFileName(self, "Olayları dışa aktar",
                                              str(Path.home() / default), "CSV (*.csv)")
        if path:
            self.export_to(Path(path))

    def export_to(self, path: Path) -> int:
        events = self.visible_events()
        try:
            n = export_csv(path, events)
        except OSError as exc:
            self.notify.emit("Dışa aktarılamadı", str(exc), Status.DANGER)
            return -1
        self.notify.emit("Olaylar dışa aktarıldı", f"{n} olay: {path}", Status.SUCCESS)
        return n
