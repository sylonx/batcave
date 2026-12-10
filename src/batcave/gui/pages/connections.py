"""Active Connections sayfasi: canli bağlantı listesi (salt-okunur).

* Arama + protokol + durum filtresi; otomatik yenileme (yalnızca sayfa gorunurken).
* Satır secilince sagda ayrıntı paneli; oradan uzak adres için kural taslagi
  olusturulabilir (Firewall Rules sayfasinda onayla acilir, kendiliginden uygulanmaz).
"""

from __future__ import annotations

from PySide6.QtCore import QTimer, Signal
from PySide6.QtGui import QHideEvent, QShowEvent
from PySide6.QtWidgets import QHBoxLayout

from batcave.gui.components.buttons import Button, IconButton
from batcave.gui.components.inputs import Dropdown, SearchBar, ToggleSwitch
from batcave.gui.components.panels import Banner, DetailPanel
from batcave.gui.components.states import StatefulView, ViewState
from batcave.gui.components.tables import DataTable
from batcave.gui.components.text import Text
from batcave.gui.components.toolbar import Toolbar
from batcave.gui.data.connections import (
    STATE_FILTERS,
    STATE_TR,
    ConnectionInfo,
    ConnectionSnapshot,
    ConnectionsProvider,
    state_text,
)
from batcave.gui.pages.common import Page
from batcave.gui.text import search_key
from batcave.gui.themes import SPACING, Status
from batcave.gui.workers import Task, run_in_background
from batcave.i18n import tr
from batcave.models.connection import ip_sort_key
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol

# Protokol ve durum öne alınır: ayrıntı paneli açıkken de görünür kalırlar.
COLUMNS = (tr("Süreç"), "PID", tr("Protokol"), tr("Durum"), tr("Yerel IP"), tr("Yerel port"),
           tr("Uzak IP"),
           tr("Uzak port"))
_COL = {name: i for i, name in enumerate(COLUMNS)}
STATE_COLUMN = COLUMNS.index(tr("Durum"))
FAMILIES = ("IPv4", "IPv6")
#: Sayısal sütunlarda boş değer ("-") her zaman sona sıralanır.
_NO_NUMBER = 1 << 20
DEFAULT_INTERVAL_MS = 2000

_STATE_STATUS = {"ESTABLISHED": Status.SUCCESS, "LISTEN": Status.INFO,
                 "TIME_WAIT": Status.MUTED, "CLOSE_WAIT": Status.WARNING}


class ConnectionsPage(Page):
    #: Ayrinti panelinden "kural olustur": FirewallRule taslagi
    create_rule_requested = Signal(object)

    def __init__(self, provider: ConnectionsProvider,
                 interval_ms: int = DEFAULT_INTERVAL_MS) -> None:
        super().__init__(tr("Aktif Bağlantılar"))
        self._provider = provider
        self._items: list[ConnectionInfo] = []
        self._task: Task | None = None
        self._busy = False

        bar = Toolbar()
        self.search = SearchBar(tr("Süreç, IP, port veya PID ara..."))
        self.search.textChanged.connect(self._fill)
        bar.add_left(self.search, 1)
        self.protocol_filter = Dropdown([tr("Tüm protokoller"), "TCP", "UDP"])
        self.state_filter = Dropdown([tr("Tüm durumlar"), *[STATE_TR[s] for s in STATE_FILTERS]])
        self.family_filter = Dropdown(["IPv4 ve IPv6", *FAMILIES])
        for f in (self.protocol_filter, self.state_filter, self.family_filter):
            f.setMinimumWidth(140)
            f.currentIndexChanged.connect(self._fill)
            bar.add_filter(f)
        self.auto = ToggleSwitch(True)
        self.auto.setToolTip(tr("Sayfa açıkken listeyi düzenli yenile"))
        self.auto.toggled.connect(self._on_auto)
        self.auto_label = Text("", "secondary")
        bar.add_right(self.auto)
        bar.add_right(self.auto_label)
        self.refresh_button = IconButton("refresh-cw", tr("Şimdi yenile (F5)"))
        self.refresh_button.clicked.connect(self.refresh)
        bar.add_right(self.refresh_button)
        self.body.addWidget(bar)

        self.note = Banner("", "", Status.INFO)
        self.note.setVisible(False)
        self.body.addWidget(self.note)

        row = QHBoxLayout()
        row.setSpacing(SPACING.lg)
        self.table = DataTable(COLUMNS, mono_columns=(1, 4, 5, 6, 7), stretch_column=6)
        self.table.setMinimumHeight(360)
        self.table.itemSelectionChanged.connect(self._on_selection)
        self.view = StatefulView(self.table, tr("Bağlantı yok"),
                                 tr("Filtrelere uyan aktif bağlantı bulunamadı."),
                                 on_retry=self.refresh)
        row.addWidget(self.view, 1)
        self.details = DetailPanel(tr("Bağlantı ayrıntısı"))
        self.block_button = self.details.add_action(
            Button(tr("Uzak adres için engelleme kuralı..."), "secondary", "ban"))
        self.block_button.clicked.connect(self._request_block_rule)
        self.details.closed.connect(self.table.clearSelection)
        row.addWidget(self.details)
        self.body.addLayout(row, 1)

        self.footer = Text("", "caption")
        self.body.addWidget(self.footer)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self.refresh)
        self.set_interval(interval_ms)
        self.view.set_state(ViewState.LOADING)

    # ---- zamanlama ---------------------------------------------------------------------
    def set_interval(self, ms: int) -> None:
        self._timer.setInterval(ms)
        self.auto_label.setText(tr("Otomatik yenile ({v0:g} sn)", v0=ms / 1000))

    def _on_auto(self, on: bool) -> None:
        if on and self.isVisible():
            self._timer.start()
            self.refresh()
        else:
            self._timer.stop()

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802
        super().showEvent(event)
        self.refresh()
        if self.auto.isChecked():
            self._timer.start()

    def hideEvent(self, event: QHideEvent) -> None:  # noqa: N802
        super().hideEvent(event)
        self._timer.stop()

    # ---- veri --------------------------------------------------------------------------
    def refresh(self) -> None:
        if self._busy:
            return
        self._busy = True
        self.refresh_button.setEnabled(False)
        self._task = run_in_background(self._provider.snapshot, self._on_loaded,
                                       self._on_error)

    def _on_loaded(self, snap: ConnectionSnapshot) -> None:
        self._busy = False
        self.refresh_button.setEnabled(True)
        self.note.set_content(tr("Kısmi bilgi"), snap.note, Status.INFO)
        self.note.setVisible(bool(snap.note))
        if snap.connections == self._items and self.table.rowCount():
            return                       # değişiklik yok: tabloyu yeniden kurma
        self._items = snap.connections
        self._fill()

    def _on_error(self, exc: Exception) -> None:
        self._busy = False
        self.refresh_button.setEnabled(True)
        self._timer.stop()
        self.auto.setChecked(False)
        self.view.set_state(ViewState.ERROR, tr("Bağlantılar okunamadı: {exc}", exc=exc))

    def visible_items(self) -> list[ConnectionInfo]:
        needle = search_key(self.search.text().strip())
        p, s = self.protocol_filter.currentIndex(), self.state_filter.currentIndex()
        f = self.family_filter.currentIndex()
        out = []
        for c in self._items:
            if p and c.protocol != ("TCP", "UDP")[p - 1]:
                continue
            if s and c.state != STATE_FILTERS[s - 1]:
                continue
            if f and c.family != FAMILIES[f - 1]:
                continue
            if needle and needle not in search_key(" ".join(
                    (c.process, str(c.pid or ""), c.local, c.remote, c.exe,
                     state_text(c.state)))):
                continue
            out.append(c)
        return out

    def _fill(self) -> None:
        items = self.visible_items()
        statuses = {(i, STATE_COLUMN): _STATE_STATUS.get(c.state, Status.MUTED)
                    for i, c in enumerate(items)}
        sort_values: dict[tuple[int, int], object] = {}
        rows = []
        for i, c in enumerate(items):
            rows.append([
                c.process,
                str(c.pid) if c.pid is not None else "-",
                c.protocol,
                state_text(c.state),
                c.local_ip or "-",
                str(c.local_port) if c.local_port else "-",
                c.remote_ip or "-",
                str(c.remote_port) if c.remote_port is not None else "-",
            ])
            sort_values[(i, _COL["PID"])] = c.pid if c.pid is not None else _NO_NUMBER
            sort_values[(i, _COL[tr("Yerel IP")])] = ip_sort_key(c.local_ip)
            sort_values[(i, _COL[tr("Yerel port")])] = c.local_port or _NO_NUMBER
            sort_values[(i, _COL[tr("Uzak IP")])] = ip_sort_key(c.remote_ip)
            sort_values[(i, _COL[tr("Uzak port")])] = (c.remote_port if c.remote_port is not None
                                                   else _NO_NUMBER)
        self.table.set_rows(rows, statuses, keys=[c.key for c in items],
                            sort_values=sort_values)
        self.view.set_state(ViewState.CONTENT if items else ViewState.EMPTY)
        est = sum(c.state == "ESTABLISHED" for c in self._items)
        lis = sum(c.state == "LISTEN" for c in self._items)
        self.footer.setText(tr("{v0} gösteriliyor  ·  toplam {v1}  ·  {est} kurulu, {lis} dinleyen",
                               v0=len(items), v1=len(self._items), est=est, lis=lis))
        if self.details.isVisible():
            self._on_selection()

    # ---- ayrinti -----------------------------------------------------------------------
    def selected(self) -> ConnectionInfo | None:
        key = self.table.selected_key()
        return next((c for c in self._items if c.key == key), None) if key else None

    def _on_selection(self) -> None:
        c = self.selected()
        if c is None:
            self.details.setVisible(False)
            return
        self.details.show_item(
            c.process, [
                ("PID", str(c.pid) if c.pid is not None else "-"),
                (tr("Uygulama yolu"), c.exe or "-"),
                (tr("Yerel adres"), c.local),
                (tr("Uzak adres"), c.remote),
                (tr("Protokol"), f"{c.protocol} / {c.family}"),
                (tr("Durum"), state_text(c.state)),
            ], mono_keys=("PID", tr("Yerel adres"), tr("Uzak adres"), tr("Uygulama yolu")),
            subheading=tr("Bilgiler yenilemeyle güncellenir."))
        self.block_button.setEnabled(bool(c.remote_ip))

    def _request_block_rule(self) -> None:
        c = self.selected()
        if c is None or not c.remote_ip:
            return
        inbound = c.state == "LISTEN" or (c.local_port < 49152 and c.remote_port and
                                          c.remote_port >= 49152)
        direction = Direction.INBOUND if inbound else Direction.OUTBOUND
        draft = FirewallRule(
            name=tr("Engelle {ip}", ip=c.remote_ip),
            direction=direction,
            action=Action.BLOCK,
            protocol=Protocol.TCP if c.protocol == "TCP" else Protocol.UDP,
            source=c.remote_ip if inbound else "",
            destination="" if inbound else c.remote_ip,
            description=tr("{process} bağlantısından oluşturuldu", process=c.process),
        )
        self.create_rule_requested.emit(draft)
