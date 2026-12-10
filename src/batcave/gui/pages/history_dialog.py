"""Kural geçmişi: Batcave kurallarını bir değişiklikten önceki haline döndürme (Phase 8).

Yalnızca Batcave'in kendi kuralları geri yüklenir; sistem kurallarına dokunulmaz.
Geri yüklemeden önce etkisi (eklenecek / silinecek / değişecek) ve risk uyarıları
gösterilir, kullanıcı onayı alınır.
"""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QWidget

from batcave.gui.components.buttons import Button
from batcave.gui.components.dialogs import ConfirmDialog, Dialog
from batcave.gui.components.states import StatefulView, ViewState
from batcave.gui.components.tables import KEY_ROLE, DataTable
from batcave.gui.components.text import Text
from batcave.gui.data.rules import HistoryProvider, risk_warning
from batcave.gui.themes import Status
from batcave.i18n import tr
from batcave.models.firewall import FirewallRule
from batcave.services.rule_history import RuleSnapshot
from batcave.services.rule_manager import RestorePlan

COLUMNS = (tr("Zaman"), tr("Değişiklik"), tr("Kural sayısı"), tr("Tam yedek"))
MAX_NAMES = 6


def _names(rules: list[FirewallRule]) -> str:
    names = [f'"{r.name}"' for r in rules[:MAX_NAMES]]
    more = len(rules) - MAX_NAMES
    return ", ".join(names) + (tr(" ve {more} kural daha", more=more) if more > 0 else "")


def plan_summary(plan: RestorePlan) -> list[str]:
    """Onay penceresindeki satırlar: ne değişecek, hangi uyarılar var."""
    lines = []
    if plan.add:
        lines.append(tr("Geri eklenecek ({v0}): {v1}", v0=len(plan.add), v1=_names(plan.add)))
    if plan.remove:
        lines.append(tr("Silinecek ({v0}): {v1}", v0=len(plan.remove), v1=_names(plan.remove)))
    if plan.change:
        lines.append(tr("Önceki haline dönecek ({v0}): {v1}", v0=len(plan.change),
                        v1=_names(plan.change)))
    if plan.skipped:
        lines.append(tr("Geri getirilmeyecek ({v0}, önceki açılışa ait geçici kural): {v1}",
                        v0=len(plan.skipped), v1=_names(plan.skipped)))
    return lines


def plan_warnings(plan: RestorePlan) -> list[str]:
    out = []
    for rule in [*plan.add, *plan.change]:
        warning = risk_warning(rule)
        if warning:
            out.append(f'"{rule.name}": {warning}')
    return out


class RuleHistoryDialog(Dialog):
    #: Onaylanan geri yükleme planı (sayfa arka planda uygular)
    restore_requested = Signal(object)
    #: (başlık, mesaj, Status)
    notify = Signal(str, str, object)

    def __init__(self, provider: HistoryProvider, write_prompt_note: str = "",
                 parent: QWidget | None = None) -> None:
        super().__init__(tr("Kural geçmişi"), parent, width=760)
        self._provider = provider
        self._prompt_note = write_prompt_note
        self._snapshots: list[RuleSnapshot] = []
        self.last_confirm: ConfirmDialog | None = None

        self.body.addWidget(Text(
            tr("Batcave her kural değişikliğinden önce kendi kurallarının bir kopyasını saklar. "
            "Bir satırı seçip o değişiklikten önceki hale dönebilirsiniz. Yalnızca Batcave "
            "kuralları geri yüklenir; sistem kurallarına dokunulmaz."), "secondary", wrap=True))
        self.table = DataTable(COLUMNS, stretch_column=1)
        self.table.setMinimumHeight(260)
        self.table.itemSelectionChanged.connect(self._on_selection)
        self.view = StatefulView(self.table, tr("Henüz geçmiş yok"),
                                 tr("Kural eklediğinizde, değiştirdiğinizde veya sildiğinizde "
                                 "burada görünür."))
        self.body.addWidget(self.view, 1)
        self.backup_note = Text(provider.backup_note, "caption", wrap=True)
        self.body.addWidget(self.backup_note)

        close = self.add_button(Button(tr("Kapat"), "secondary"))
        close.clicked.connect(self.reject)
        self.restore_button = self.add_button(
            Button(tr("Bu değişiklikten önceki hale dön"), "primary", "history"))
        self.restore_button.clicked.connect(self.confirm_selected)
        self.reload()

    def reload(self) -> None:
        try:
            self._snapshots = self._provider.history()
        except Exception as exc:  # noqa: BLE001 - kullanıcıya gösterilir
            self.view.set_state(ViewState.ERROR, str(exc))
            self._snapshots = []
            self._on_selection()
            return
        rows = [[s.time.astimezone().strftime("%d.%m.%Y %H:%M"), s.operation,
                 str(s.rule_count), tr("Var") if s.system_backup else tr("-")]
                for s in self._snapshots]
        tips = {s.id: s.system_backup for s in self._snapshots}
        self.table.set_rows(rows, keys=[s.id for s in self._snapshots],
                            sort_values={(r, 0): s.id for r, s in enumerate(self._snapshots)})
        self.table.sortItems(0, Qt.SortOrder.DescendingOrder)      # en yeni üstte
        for r in range(self.table.rowCount()):
            key, item = self.table.item(r, 0), self.table.item(r, 3)
            tip = tips.get(key.data(KEY_ROLE)) if key is not None else None
            if item is not None and tip:
                item.setToolTip(tip)
        self.view.set_state(ViewState.CONTENT if rows else ViewState.EMPTY)
        self._on_selection()

    def selected_snapshot(self) -> int | None:
        key = self.table.selected_key()
        return int(key) if isinstance(key, int) else None

    def _on_selection(self) -> None:
        self.restore_button.setEnabled(self.selected_snapshot() is not None)

    def confirm_selected(self) -> ConfirmDialog | None:
        snap_id = self.selected_snapshot()
        if snap_id is None:
            return None
        try:
            plan = self._provider.plan_restore(snap_id)
        except Exception as exc:  # noqa: BLE001 - kullanıcıya gösterilir
            self.notify.emit(tr("Geçmiş okunamadı"), str(exc), Status.DANGER)
            return None
        if plan.empty:
            self.notify.emit(tr("Değişiklik yok"),
                             tr("Batcave kuralları zaten bu kayıttaki haliyle aynı."), Status.INFO)
            return None
        warnings = plan_warnings(plan)
        notes = [*plan_summary(plan), *warnings]
        if plan.boot_hook:
            notes.append(tr("Kalıcı/geçici kuralların yeniden başlatmadan sonra doğru uygulanması "
                         "için açılış servisi/görevi de kurulacak."))
        notes.append(tr("Geri yüklemeden önce mevcut durum geçmişe kaydedilir; bu işlem de geri "
                     "alınabilir."))
        if self._prompt_note:
            notes.append(self._prompt_note)
        when = plan.snapshot.time.astimezone().strftime("%d.%m.%Y %H:%M")
        confirm = ConfirmDialog(
            tr("Kurallar geri yüklensin mi?"),
            tr('Batcave kuralları "{operation}" değişikliğinden ({when}) önceki haline dönecek.',
               operation=plan.snapshot.operation, when=when),
            tr("Geri yükle"), danger=bool(warnings or plan.remove),
            details="\n\n".join(notes), parent=self)
        confirm.accepted.connect(lambda: self._accepted(plan))
        confirm.open()
        self.last_confirm = confirm
        return confirm

    def _accepted(self, plan: RestorePlan) -> None:
        self.restore_requested.emit(plan)
        self.accept()
