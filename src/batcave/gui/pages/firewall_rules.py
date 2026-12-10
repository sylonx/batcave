"""Firewall Rules sayfasi: kuralları listeleme, arama, filtreleme ve yonetim.

* Sistem kuralları salt-okunurdur (kilit ikonu); yalnızca Batcave kuralları
  duzenlenir, etkinlestirilir/devre dışı birakilir veya silinir.
* Her yazma islemi oncesi onay alinir; sonuc toast + bildirim merkezine yazilir.
* Linux'ta (yetkisiz) kuralları okumak parola istedigi için sayfa kendiliginden
  yuklenmez; kullanıcı "Kuralları yükle" der.
* Başarılı yazmalardan sonra liste yerelde güncellenir (ikinci bir parola
  istemi acmamak için); "Yenile" her zaman gerçek durumu okur.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import Any

from PySide6.QtCore import QPoint, Qt, Signal
from PySide6.QtGui import QAction, QShowEvent
from PySide6.QtWidgets import QFrame, QHBoxLayout, QMenu, QVBoxLayout

from batcave.gui.components.buttons import Button, IconButton
from batcave.gui.components.dialogs import ConfirmDialog
from batcave.gui.components.inputs import Dropdown, SearchBar
from batcave.gui.components.states import StatefulView, ViewState
from batcave.gui.components.status import Badge
from batcave.gui.components.tables import DataTable
from batcave.gui.components.text import Text
from batcave.gui.components.toolbar import Toolbar
from batcave.gui.data.rules import (
    ACTION_TR,
    HistoryProvider,
    RulesProvider,
    is_missing,
    is_stored_only,
    risk_warning,
    rule_row,
)
from batcave.gui.icons import icon
from batcave.gui.pages.common import Page
from batcave.gui.pages.history_dialog import RuleHistoryDialog
from batcave.gui.pages.rule_dialog import RuleDialog
from batcave.gui.text import search_key
from batcave.gui.themes import SPACING, Status
from batcave.gui.workers import Task, run_in_background
from batcave.i18n import tr
from batcave.models.firewall import (
    Action,
    Direction,
    FirewallRule,
    FirewallStatus,
    WriteResult,
)
from batcave.services.rule_manager import RestorePlan

COLUMNS = (tr("Kural adı"), tr("Yön"), tr("Eylem"), tr("Protokol"), tr("Kaynak"), tr("Hedef"),
           tr("Port"), tr("Durum"))
MONO_COLUMNS = (4, 5, 6)

_DIR_FILTER = (tr("Tüm yönler"), tr("Gelen"), tr("Giden"))
_ACT_FILTER = (tr("Tüm eylemler"), tr("İzin ver"), tr("Engelle"))
_OWNER_FILTER = (tr("Tüm kurallar"), tr("Batcave kuralları"), tr("Sistem kuralları"))
_STATE_FILTER = (tr("Tüm durumlar"), tr("Etkin"), tr("Devre dışı"), tr("Firewall'da yok"))


class FirewallRulesPage(Page):
    #: (baslik, mesaj, Status) -> MainWindow bildirim merkezine iletir
    notify = Signal(str, str, object)
    #: (FirewallStatus, list[FirewallRule]) - yukleme ve her degisiklikten sonra
    rules_changed = Signal(object, object)
    #: (olay basligi, kural adi) - basarili kural degisikligi (Security Events'e yazilir)
    rule_event = Signal(str, str)

    def __init__(self, provider: RulesProvider) -> None:
        super().__init__(tr("Firewall Kuralları"))
        self._provider = provider
        self._rules: list[FirewallRule] = []
        self._status: FirewallStatus | None = None
        self._task: Task | None = None
        self._busy = False
        self._loaded = False

        # ---- arac cubugu -------------------------------------------------------------
        bar = Toolbar()
        self.search = SearchBar(tr("Kural, IP veya port ara..."))
        self.search.textChanged.connect(self._fill)
        bar.add_left(self.search, 1)
        self.direction_filter = Dropdown(_DIR_FILTER)
        self.action_filter = Dropdown(_ACT_FILTER)
        self.owner_filter = Dropdown(_OWNER_FILTER)
        self.state_filter = Dropdown(_STATE_FILTER)
        for f in (self.direction_filter, self.action_filter, self.owner_filter,
                  self.state_filter):
            f.setMinimumWidth(130)
            f.currentIndexChanged.connect(self._fill)
            bar.add_filter(f)
        self.refresh_button = IconButton("refresh-cw", tr("Kuralları yeniden oku (F5)"))
        self.refresh_button.clicked.connect(self.refresh)
        bar.add_right(self.refresh_button)
        self.history_button = IconButton("history", tr("Kural geçmişi ve geri alma"))
        self.history_button.clicked.connect(lambda: self.open_history())
        self.history_button.setVisible(isinstance(provider, HistoryProvider))
        bar.add_right(self.history_button)
        self.add_button = Button(tr("Kural ekle"), "primary", "plus")
        self.add_button.setToolTip(tr("Yeni kural (Ctrl+N)"))
        self.add_button.clicked.connect(lambda: self.open_add_dialog())
        bar.add_right(self.add_button)
        self.body.addWidget(bar)

        # ---- secim cubugu ------------------------------------------------------------
        self.selection_bar = QFrame()
        self.selection_bar.setProperty("selection-bar", True)
        sb = QHBoxLayout(self.selection_bar)
        sb.setContentsMargins(SPACING.md, SPACING.xs, SPACING.xs, SPACING.xs)
        sb.setSpacing(SPACING.sm)
        self.selection_badge = Badge("", Status.ACCENT)
        self.selection_text = Text("", "secondary")
        sb.addWidget(self.selection_badge)
        sb.addWidget(self.selection_text, 1)
        self.edit_button = Button(tr("Düzenle"), "ghost", "pencil")
        self.toggle_button = Button(tr("Devre dışı bırak"), "ghost", "circle-x")
        self.delete_button = Button(tr("Sil"), "ghost", "trash-2")
        self.delete_button.setToolTip(tr("Seçili kuralı sil (Delete)"))
        self.edit_button.clicked.connect(self.edit_selected)
        self.toggle_button.clicked.connect(self.toggle_selected)
        self.delete_button.clicked.connect(self.delete_selected)
        for b in (self.edit_button, self.toggle_button, self.delete_button):
            sb.addWidget(b)
        self.body.addWidget(self.selection_bar)

        # ---- tablo -------------------------------------------------------------------
        self.table = DataTable(COLUMNS, MONO_COLUMNS, stretch_column=0)
        self.table.setMinimumHeight(360)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._context_menu)
        self.table.itemSelectionChanged.connect(self._on_selection)
        self.table.doubleClicked.connect(lambda _i: self.edit_selected())
        self.view = StatefulView(self.table, tr("Kural bulunamadı"),
                                 tr("Arama veya filtreleri değiştirmeyi deneyin."),
                                 on_retry=self.refresh)
        self.body.addWidget(self.view, 1)

        self.footer = Text("", "caption")
        self.body.addWidget(self.footer)

        if provider.requires_prompt:
            self._show_prompt_state()
        self._on_selection()

    # ---- yukleme -----------------------------------------------------------------------
    def _show_prompt_state(self) -> None:
        e = self.view.empty
        e.title.setText(tr("Kuralları okumak yetki gerektirir"))
        e.message.setText(tr("Linux'ta nftables kuralları yalnızca yönetici tarafından "
                          "okunabilir. Yüklemek için parolanız istenecek."))
        e.message.setVisible(True)
        if e.action is None:
            e.action = Button(tr("Kuralları yükle"), "primary", "lock")
            lay = e.layout()
            assert isinstance(lay, QVBoxLayout)
            lay.addWidget(e.action, 0, Qt.AlignmentFlag.AlignHCenter)
            e.action.clicked.connect(self.refresh)
        self.view.set_state(ViewState.EMPTY)
        self.footer.setText(tr("Kurallar henüz yüklenmedi."))

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802
        super().showEvent(event)
        if not self._loaded and not self._provider.requires_prompt and not self._busy:
            self.refresh()

    def mark_stale(self) -> None:
        """Kurallar başka bir sayfadan değişti (ör. uygulama kontrolü): görünürse yenile,
        değilse bir sonraki gösterimde (yetki istemi gerekmiyorsa) yeniden yükle."""
        if self.isVisible() and not self._provider.requires_prompt:
            self.refresh()
        else:
            self._loaded = False

    def refresh(self) -> None:
        if self._busy:
            return
        self._set_busy(True)
        self.view.set_state(ViewState.LOADING)
        self._task = run_in_background(self._provider.load, self._on_loaded, self._on_error)

    def _on_loaded(self, data: tuple[FirewallStatus, list[FirewallRule]]) -> None:
        self._set_busy(False)
        self._loaded = True
        self._status, self._rules = data
        self._restore_empty_text()
        self._fill()
        self.rules_changed.emit(self._status, list(self._rules))

    def _on_error(self, exc: Exception) -> None:
        self._set_busy(False)
        self.view.set_state(ViewState.ERROR, tr("Kurallar okunamadı: {exc}", exc=exc))
        self.footer.setText("")
        self.notify.emit(tr("Kurallar okunamadı"), str(exc), Status.DANGER)

    def _restore_empty_text(self) -> None:
        e = self.view.empty
        e.title.setText(tr("Kural bulunamadı"))
        e.message.setText(tr("Arama veya filtreleri değiştirmeyi deneyin."))
        if e.action is not None:
            e.action.hide()

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        self.refresh_button.setEnabled(not busy)
        self.add_button.setEnabled(not busy)
        self.history_button.setEnabled(not busy)
        self._on_selection()

    # ---- filtreleme --------------------------------------------------------------------
    def visible_rules(self) -> list[FirewallRule]:
        needle = search_key(self.search.text().strip())
        d, a = self.direction_filter.currentIndex(), self.action_filter.currentIndex()
        o, s = self.owner_filter.currentIndex(), self.state_filter.currentIndex()
        out = []
        for r in self._rules:
            if d and r.direction is not (Direction.INBOUND, Direction.OUTBOUND)[d - 1]:
                continue
            if a and r.action is not (Action.ALLOW, Action.BLOCK)[a - 1]:
                continue
            if o and r.managed != (o == 1):
                continue
            if s and _state_index(r) != s:
                continue
            hay = search_key(" ".join([*rule_row(r), r.description, r.program_path]))
            if needle and needle not in hay:
                continue
            out.append(r)
        return out

    def _key(self, rule: FirewallRule) -> str:
        return rule.id or f"sys:{self._rules.index(rule)}"

    def _fill(self) -> None:
        if not self._loaded:
            return
        rules = self.visible_rules()
        statuses: dict[tuple[int, int], Status] = {}
        icons = {}
        for i, r in enumerate(rules):
            statuses[(i, 2)] = Status.DANGER if r.action is Action.BLOCK else (
                Status.SUCCESS if r.action is Action.ALLOW else Status.MUTED)
            statuses[(i, 7)] = Status.WARNING if is_missing(r) else (
                Status.SUCCESS if r.enabled else Status.MUTED)
            if not r.managed:
                statuses[(i, 0)] = Status.MUTED
            icons[(i, 0)] = icon("shield-check" if r.managed else "lock",
                                 Status.ACCENT if r.managed else Status.MUTED)
        self.table.set_rows([rule_row(r) for r in rules], statuses,
                            keys=[self._key(r) for r in rules], icons=icons)
        self.view.set_state(ViewState.CONTENT if rules else ViewState.EMPTY)
        managed = sum(r.managed for r in self._rules)
        missing = sum(is_missing(r) for r in self._rules)
        parts = [tr("{v0} kural gösteriliyor", v0=len(rules)),
                 tr("toplam {v0} ({managed} Batcave, {v1} sistem)", v0=len(self._rules),
                    managed=managed, v1=len(self._rules) - managed)]
        if missing:
            parts.append(tr("{missing} Batcave kuralı firewall'da bulunamadı (sağ tık > Yeniden "
                            "uygula)", missing=missing))
        parts.append(tr("Sistem kuralları salt-okunurdur."))
        self.footer.setText("  ·  ".join(parts))

    # ---- secim -------------------------------------------------------------------------
    def selected_rule(self) -> FirewallRule | None:
        key = self.table.selected_key()
        if key is None:
            return None
        return next((r for r in self._rules if self._key(r) == key), None)

    def _on_selection(self) -> None:
        rule = self.selected_rule() if self._loaded else None
        self.selection_bar.setVisible(rule is not None)
        if rule is None:
            return
        editable = rule.managed and rule.id is not None and not self._busy
        self.selection_badge.setText(tr("Batcave") if rule.managed else tr("Sistem"))
        self.selection_badge.set_status(Status.ACCENT if rule.managed else Status.MUTED)
        self.selection_text.setText(
            rule.name if rule.managed else tr("{name}  -  sistem kuralı, değiştirilemez",
                                              name=rule.name))
        self.edit_button.setText(tr("Düzenle") if rule.managed else tr("Görüntüle"))
        self.edit_button.setEnabled(not self._busy)
        text, icon_name = _toggle_label(rule)
        self.toggle_button.setText(text)
        self.toggle_button.setIcon(icon(icon_name))
        can_toggle = editable and (self._provider.supports_disable or is_missing(rule))
        self.toggle_button.setEnabled(can_toggle)
        if not rule.managed:
            self.toggle_button.setToolTip(tr("Sistem kuralı"))
        elif is_missing(rule):
            self.toggle_button.setToolTip(tr("Kural Batcave'de kayıtlı ama firewall'da yok; "
                                          "aynı kimlikle yeniden eklenir."))
        else:
            self.toggle_button.setToolTip(self._provider.disable_note)
        self.delete_button.setEnabled(editable)

    def _context_menu(self, pos: QPoint) -> None:
        rule = self.selected_rule()
        if rule is None:
            return
        menu = QMenu(self)
        editable = rule.managed and rule.id is not None and not self._busy

        def add(text: str, icon_name: str, fn: Callable[[], object], enabled: bool) -> QAction:
            act = menu.addAction(icon(icon_name), text)
            act.setEnabled(enabled)
            act.triggered.connect(fn)
            return act

        add(tr("Düzenle") if rule.managed else tr("Görüntüle"), "pencil", self.edit_selected,
            not self._busy)
        add(tr("Kopyasını oluştur"), "plus", lambda: self.open_add_dialog(rule, duplicate=True),
            not self._busy)
        text, icon_name = _toggle_label(rule)
        add(text, icon_name, self.toggle_selected,
            editable and (self._provider.supports_disable or is_missing(rule)))
        menu.addSeparator()
        add(tr("Sil"), "trash-2", self.delete_selected, editable)
        menu.exec(self.table.viewport().mapToGlobal(pos))

    # ---- islemler ----------------------------------------------------------------------
    def _dialog(self, rule: FirewallRule | None = None, **kw: Any) -> RuleDialog:
        p = self._provider
        return RuleDialog(rule, supports_program=p.supports_program,
                          program_note=p.program_note, supports_disable=p.supports_disable,
                          disable_note=p.disable_note,
                          supports_logging=getattr(p, "supports_logging", False),
                          logging_note=getattr(p, "logging_note", ""), parent=self, **kw)

    def open_add_dialog(self, prefill: FirewallRule | None = None,
                        duplicate: bool = False) -> RuleDialog:
        dlg = self._dialog(prefill, duplicate=duplicate, draft=prefill is not None)
        dlg.accepted.connect(lambda: self._confirm_apply(dlg, None))
        dlg.open()
        return dlg

    def edit_selected(self) -> RuleDialog | None:
        rule = self.selected_rule()
        if rule is None or self._busy:
            return None
        if not rule.managed or rule.id is None:
            dlg = self._dialog(rule, read_only=True)
            dlg.finished.connect(
                lambda code: code == 2 and self.open_add_dialog(rule, duplicate=True))
            dlg.open()
            return dlg
        dlg = self._dialog(rule)
        dlg.accepted.connect(lambda: self._confirm_apply(dlg, rule))
        dlg.open()
        return dlg

    def _confirm_apply(self, dlg: RuleDialog, original: FirewallRule | None) -> None:
        new = dlg.result_rule()
        warning = risk_warning(new)
        verb = tr("eklensin") if original is None else tr("güncellensin")
        notes = (warning, self._boot_note(new), self._provider.write_prompt_note)
        confirm = ConfirmDialog(
            tr("Kural {verb} mi?", verb=verb),
            tr('"{name}" kuralı firewall\'a uygulanacak.', name=new.name)
            if original is None else tr('"{name}" kuralı değiştirilecek.', name=original.name),
            tr("Uygula"), danger=bool(warning),
            details="\n\n".join(x for x in notes if x),
            parent=self,
        )
        confirm.accepted.connect(lambda: self._apply(new, original))
        confirm.open()
        self.last_confirm = confirm

    def _apply(self, rule: FirewallRule, original: FirewallRule | None) -> None:
        if original is None:
            def work() -> WriteResult:
                return self._provider.add(rule)

            def done(res: WriteResult) -> None:
                self._rules.append(self._provider.view(res.id)
                                   or replace(rule, id=res.id, managed=True))
                self._after_write(tr("Kural eklendi"), rule.name, res)
        else:
            assert original.id is not None
            rid = original.id

            def work() -> WriteResult:
                return self._provider.update(rid, rule)

            def done(res: WriteResult) -> None:
                self._replace(rid, self._provider.view(rid)
                              or replace(rule, id=rid, managed=True))
                self._after_write(tr("Kural güncellendi"), rule.name, res)
        self._run(work, done, tr("Kural uygulanamadı"))

    def toggle_selected(self) -> None:
        rule = self.selected_rule()
        if rule is None or rule.id is None or not rule.managed:
            return
        if is_missing(rule):
            self.restore_selected()
            return
        if not self._provider.supports_disable:
            return
        new = replace(rule, enabled=not rule.enabled)
        if rule.enabled:
            notes = [
                tr("Bu bir engelleme kuralı; devre dışı kalınca ilgili trafik serbest kalır.")
                if rule.action is Action.BLOCK else "",
                self._provider.disable_note, self._provider.write_prompt_note,
            ]
            confirm = ConfirmDialog(
                tr("Kural devre dışı bırakılsın mı?"),
                tr('"{name}" kuralı artık uygulanmayacak.', name=rule.name), tr("Devre dışı bırak"),
                details="\n\n".join(n for n in notes if n), parent=self)
        else:
            warning = risk_warning(new)
            notes = [warning, self._boot_note(new), self._provider.write_prompt_note]
            confirm = ConfirmDialog(
                tr("Kural etkinleştirilsin mi?"), tr('"{name}" kuralı yeniden uygulanacak.',
                                                     name=rule.name),
                tr("Etkinleştir"), danger=bool(warning),
                details="\n\n".join(x for x in notes if x), parent=self)
        rid = rule.id

        def work() -> WriteResult:
            return self._provider.update(rid, new)

        def done(res: WriteResult) -> None:
            self._replace(rid, self._provider.view(rid) or new)
            self._after_write(tr("Kural etkinleştirildi") if new.enabled
                              else tr("Kural devre dışı bırakıldı"), rule.name, res)

        confirm.accepted.connect(lambda: self._run(work, done, tr("Kural değiştirilemedi")))
        confirm.open()
        self.last_confirm = confirm

    def delete_selected(self) -> None:
        rule = self.selected_rule()
        if rule is None or rule.id is None or not rule.managed:
            return
        rid = rule.id
        where = (tr("Kural yalnızca Batcave'de saklanıyor; firewall'a dokunulmaz.")
                 if is_stored_only(rule) else self._provider.write_prompt_note)
        confirm = ConfirmDialog(
            tr("Kural silinsin mi?"), tr('"{name}" kuralı kalıcı olarak silinecek.',
                                         name=rule.name), tr("Sil"),
            danger=True,
            details=tr("{v0} kuralı. Gerekirse Kural geçmişi'nden geri alınabilir. {where}",
                       v0=ACTION_TR[rule.action], where=where),
            parent=self)

        def work() -> WriteResult:
            self._provider.remove(rid)
            return WriteResult(rid)

        def done(res: WriteResult) -> None:
            self._rules = [r for r in self._rules if r.id != rid]
            self._after_write(tr("Kural silindi"), rule.name, res, Status.WARNING)

        confirm.accepted.connect(lambda: self._run(work, done, tr("Kural silinemedi")))
        confirm.open()
        self.last_confirm = confirm

    def restore_selected(self) -> None:
        """Batcave'de kayıtlı ama firewall'da bulunamayan kuralı yeniden uygular."""
        rule = self.selected_rule()
        if rule is None or rule.id is None or not is_missing(rule):
            return
        rid = rule.id
        warning = risk_warning(rule)
        confirm = ConfirmDialog(
            tr("Kural yeniden uygulansın mı?"),
            tr('"{name}" Batcave\'de kayıtlı ama firewall\'da bulunamadı (dışarıdan silinmiş ya '
               "da sistem yeniden başlatılmış olabilir). Aynı kimlikle yeniden eklenecek.",
               name=rule.name), tr("Yeniden uygula"), danger=bool(warning),
            details="\n\n".join(x for x in (warning, self._boot_note(rule),
                                              self._provider.write_prompt_note) if x),
            parent=self)

        def work() -> WriteResult:
            return self._provider.restore(rid)

        def done(res: WriteResult) -> None:
            self._replace(rid, self._provider.view(rid) or rule)
            self._after_write(tr("Kural yeniden uygulandı"), rule.name, res)

        confirm.accepted.connect(lambda: self._run(work, done, tr("Kural uygulanamadı")))
        confirm.open()
        self.last_confirm = confirm

    def open_history(self) -> RuleHistoryDialog | None:
        if not isinstance(self._provider, HistoryProvider) or self._busy:
            return None
        dlg = RuleHistoryDialog(self._provider, self._provider.write_prompt_note, parent=self)
        dlg.notify.connect(self.notify.emit)
        dlg.restore_requested.connect(self._restore_plan)
        dlg.open()
        self.last_history = dlg
        return dlg

    def _restore_plan(self, plan: RestorePlan) -> None:
        provider = self._provider
        assert isinstance(provider, HistoryProvider)
        ids = [s.id for s in plan.records]

        def work() -> WriteResult:
            return provider.apply_restore(plan)

        def done(res: WriteResult) -> None:
            restored = [r for rid in ids if (r := self._provider.view(rid)) is not None]
            self._rules = [r for r in self._rules if not r.managed] + restored
            text = tr("{v0} geri eklendi, {v1} silindi, {v2} önceki haline döndü", v0=len(plan.add),
                      v1=len(plan.remove), v2=len(plan.change))
            self._after_write(tr("Kurallar geçmişten geri yüklendi"), text, res)

        self._run(work, done, tr("Kurallar geri yüklenemedi"))

    # ---- yardimcilar -------------------------------------------------------------------
    def _replace(self, rule_id: str, rule: FirewallRule) -> None:
        self._rules = [rule if r.id == rule_id else r for r in self._rules]

    def _boot_note(self, rule: FirewallRule) -> str:
        try:
            return self._provider.boot_hook_note(rule)
        except Exception as exc:  # noqa: BLE001 - not yalnızca bilgi; hata gösterilir
            return tr("Açılış servisi durumu okunamadı: {exc}", exc=exc)

    def _run(self, work: Callable[[], WriteResult], done: Callable[[WriteResult], None],
             error_title: str) -> None:
        self._set_busy(True)

        def ok(result: WriteResult) -> None:
            self._set_busy(False)
            done(result)

        def fail(exc: Exception) -> None:
            self._set_busy(False)
            self.notify.emit(error_title, str(exc), Status.DANGER)

        self._task = run_in_background(work, ok, fail)

    def _after_write(self, title: str, name: str, result: WriteResult,
                     status: Status = Status.SUCCESS) -> None:
        self._fill()
        self.table.select_key(result.id)
        self.notify.emit(title, name, status)
        if result.boot_hook == "installed":
            self.notify.emit(tr("Açılış servisi kuruldu"),
                             tr("Kalıcı/geçici kurallar yeniden başlatmadan sonra doğru "
                                "uygulanacak."),
                             Status.INFO)
            self.rule_event.emit(tr("Açılış servisi kuruldu"), name)
        elif result.boot_hook_failed:
            self.notify.emit(
                tr("Kural uygulandı, açılış adımı başarısız"),
                tr("{boot_hook_error} Kural şu an etkin, ancak yeniden başlatmadan sonra beklenen "
                   "durumda olmayabilir.", boot_hook_error=result.boot_hook_error), Status.WARNING)
        self.rule_event.emit(f"{title}: {name}", name)
        if self._status is not None:
            self.rules_changed.emit(self._status, list(self._rules))




def _state_index(rule: FirewallRule) -> int:
    """Durum filtresindeki sıra: 1 etkin, 2 devre dışı, 3 firewall'da yok."""
    if is_missing(rule):
        return 3
    return 1 if rule.enabled else 2


def _toggle_label(rule: FirewallRule) -> tuple[str, str]:
    if is_missing(rule):
        return tr("Yeniden uygula"), "refresh-cw"
    return (tr("Devre dışı bırak"), "circle-x") if rule.enabled else (tr("Etkinleştir"),
                                                                      "circle-check")
