"""Settings sayfasi: solda 7 kategori, sagda ayar satirlari, altta kaydet cubugu.

Degistirilemeyen ayarlar gizlenmez; nedeni (or. "Güvenlik ilkesi gereği
kapatılamaz") yaninda yazar.
"""

from __future__ import annotations

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QListWidget,
    QListWidgetItem,
    QSpinBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from batcave.gui.components.buttons import Button
from batcave.gui.components.cards import Card
from batcave.gui.components.dialogs import ConfirmDialog
from batcave.gui.components.inputs import Dropdown, ToggleSwitch
from batcave.gui.components.status import Badge
from batcave.gui.components.text import Text
from batcave.gui.data.rules import BootHookProvider
from batcave.gui.data.settings import (
    CATEGORIES,
    SETTINGS,
    SettingDef,
    SettingKind,
    SettingsProvider,
    defaults,
)
from batcave.gui.icons import icon
from batcave.gui.pages.common import Page
from batcave.gui.themes import SPACING, Status
from batcave.gui.workers import Task, run_in_background
from batcave.i18n import tr


class BootHookRow(QFrame):
    """Başlangıç: açılış servisi/görevi durumu ve kaldırma (ürün Phase 3).

    Kurulum burada yapılmaz: ilgili ilk kural oluşturulurken onayla kurulur. Burada
    yalnızca durum görülür ve istenirse kaldırılır (geri alınabilirlik).
    """

    notify = Signal(str, str, object)

    def __init__(self, provider: BootHookProvider, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("setting-row", True)
        self._provider = provider
        self._task: Task | None = None
        row = QHBoxLayout(self)
        row.setContentsMargins(0, SPACING.md, 0, SPACING.md)
        row.setSpacing(SPACING.lg)
        col = QVBoxLayout()
        col.setSpacing(SPACING.xxs)
        head = QHBoxLayout()
        head.setSpacing(SPACING.sm)
        head.addWidget(Text(provider.boot_hook_title))
        self.badge = Badge(tr("Denetleniyor"), Status.MUTED)
        head.addWidget(self.badge)
        head.addStretch(1)
        col.addLayout(head)
        col.addWidget(Text(provider.boot_hook_description, "caption", wrap=True))
        row.addLayout(col, 1)
        self.remove_button = Button(tr("Kaldır"), "secondary", "trash-2")
        self.remove_button.setEnabled(False)
        self.remove_button.clicked.connect(self._confirm_remove)
        row.addWidget(self.remove_button, 0, Qt.AlignmentFlag.AlignVCenter)

    def refresh(self) -> None:
        self._task = run_in_background(self._provider.boot_hook_status, self.show_status,
                                       lambda exc: self.show_status(None))

    def show_status(self, installed: bool | None) -> None:
        text, status = {True: (tr("Kurulu"), Status.SUCCESS), False: (tr("Kurulu değil"),
                                                                      Status.MUTED),
                        None: (tr("Durum okunamadı"), Status.WARNING)}[installed]
        self.badge.setText(text)
        self.badge.set_status(status)
        self.remove_button.setEnabled(installed is not False)

    def _confirm_remove(self) -> None:
        dlg = ConfirmDialog(
            tr("Açılış servisi kaldırılsın mı?"),
            tr("{boot_hook_title}: bu adım kaldırılacak. Firewall'daki mevcut kurallara "
               "dokunulmaz.", boot_hook_title=self._provider.boot_hook_title),
            tr("Kaldır"), danger=True,
            details=tr("Kaldırıldıktan sonra yeniden başlatmada kalıcı/geçici ayrımı "
                    "uygulanmaz. Gerektiğinde ilgili ilk kuralda yeniden kurulması önerilir."),
            parent=self)
        dlg.accepted.connect(self._remove)
        dlg.open()
        self.last_confirm = dlg

    def _remove(self) -> None:
        self.remove_button.setEnabled(False)

        def ok(removed: bool) -> None:
            self.show_status(False)
            title = tr("Açılış servisi kaldırıldı") if removed else tr("Zaten kurulu değil")
            self.notify.emit(title, self._provider.boot_hook_title, Status.INFO)

        def fail(exc: Exception) -> None:
            self.refresh()
            self.notify.emit(tr("Açılış servisi kaldırılamadı"), str(exc), Status.DANGER)

        self._task = run_in_background(self._provider.uninstall_boot_hook, ok, fail)


class SettingRow(QFrame):
    changed = Signal(str, object)

    def __init__(self, d: SettingDef, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("setting-row", True)
        self.definition = d
        row = QHBoxLayout(self)
        row.setContentsMargins(0, SPACING.md, 0, SPACING.md)
        row.setSpacing(SPACING.lg)
        col = QVBoxLayout()
        col.setSpacing(SPACING.xxs)
        head = QHBoxLayout()
        head.setSpacing(SPACING.sm)
        head.addWidget(Text(d.label))
        if d.note:
            head.addWidget(Badge(d.note, Status.MUTED if d.editable else Status.NEUTRAL))
        head.addStretch(1)
        col.addLayout(head)
        col.addWidget(Text(d.description, "caption", wrap=True))
        row.addLayout(col, 1)

        self.control: QWidget
        if d.kind is SettingKind.TOGGLE:
            sw = ToggleSwitch(bool(d.default))
            sw.toggled.connect(lambda v: self.changed.emit(d.key, v))
            self.control = sw
        elif d.kind is SettingKind.CHOICE:
            dd = Dropdown([label for _, label in d.choices])
            dd.setMinimumWidth(180)
            dd.currentIndexChanged.connect(self._on_choice)
            self.control = dd
        else:
            sb = QSpinBox()
            sb.setRange(d.minimum, d.maximum)
            sb.setSingleStep(d.step)
            sb.setSuffix(d.suffix)
            sb.setMinimumWidth(140)
            sb.setAlignment(Qt.AlignmentFlag.AlignRight)
            sb.valueChanged.connect(lambda v: self.changed.emit(d.key, int(v)))
            self.control = sb
        self.control.setEnabled(d.editable)
        self.control.setAccessibleName(d.label)
        row.addWidget(self.control, 0, Qt.AlignmentFlag.AlignVCenter)

    def _on_choice(self, index: int) -> None:
        if index >= 0:
            self.changed.emit(self.definition.key, self.definition.choices[index][0])

    def set_value(self, value: object) -> None:
        c = self.control
        c.blockSignals(True)
        if isinstance(c, ToggleSwitch):
            c.setChecked(bool(value))
            c._set_knob(1.0 if value else 0.0)
        elif isinstance(c, Dropdown):
            keys = [k for k, _ in self.definition.choices]
            if value in keys:
                c.setCurrentIndex(keys.index(str(value)))
        elif isinstance(c, QSpinBox):
            c.setValue(int(value))  # type: ignore[call-overload]
        c.blockSignals(False)


class SettingsPage(Page):
    notify = Signal(str, str, object)
    #: Kaydedilen degerler (or. yenileme araligi diger sayfalara iletilir)
    saved = Signal(dict)

    def __init__(self, provider: SettingsProvider,
                 boot_hook: BootHookProvider | None = None) -> None:
        super().__init__(tr("Ayarlar"))
        self.limit_width()
        self._provider = provider
        self._saved: dict[str, object] = {}
        self._values: dict[str, object] = {}
        self.rows: dict[str, SettingRow] = {}
        self.boot_hook_row: BootHookRow | None = None

        row = QHBoxLayout()
        row.setSpacing(SPACING.lg)
        nav_card = Card()
        nav_card.setFixedWidth(232)
        self.nav = QListWidget()
        self.nav.setObjectName("SettingsNav")
        self.nav.setIconSize(QSize(16, 16))
        self.nav.setFrameShape(QFrame.Shape.NoFrame)
        for c in CATEGORIES:
            QListWidgetItem(icon(c.icon), c.title, self.nav)
        self.nav.setFixedHeight(len(CATEGORIES) * 40 + 8)
        nav_card.add(self.nav)
        nav_card.layout_.addStretch(1)
        row.addWidget(nav_card, 0, Qt.AlignmentFlag.AlignTop)

        self.pages = QStackedWidget()
        for c in CATEGORIES:
            card = Card()
            card.add(Text(c.title, "section-title"))
            card.add(Text(c.description, "secondary", wrap=True))
            card.layout_.addSpacing(SPACING.sm)
            for d in (d for d in SETTINGS if d.category == c.key):
                r = SettingRow(d)
                r.changed.connect(self._on_changed)
                self.rows[d.key] = r
                card.add(r)
            if c.key == "startup" and boot_hook is not None:
                self.boot_hook_row = BootHookRow(boot_hook)
                self.boot_hook_row.notify.connect(self.notify)
                card.add(self.boot_hook_row)
            card.layout_.addStretch(1)
            self.pages.addWidget(card)
        row.addWidget(self.pages, 1, Qt.AlignmentFlag.AlignTop)
        self.body.addLayout(row)
        self.body.addStretch(1)

        footer = QHBoxLayout()
        footer.setSpacing(SPACING.sm)
        self.state_text = Text("", "caption")
        footer.addWidget(self.state_text, 1)
        self.reset_button = Button(tr("Varsayılanlara dön"), "ghost", "refresh-cw")
        self.reset_button.clicked.connect(self._confirm_reset)
        self.discard_button = Button(tr("Vazgeç"), "secondary")
        self.discard_button.clicked.connect(self.discard)
        self.save_button = Button(tr("Kaydet"), "primary", "check")
        self.save_button.clicked.connect(self.save)
        for b in (self.reset_button, self.discard_button, self.save_button):
            footer.addWidget(b)
        self.body.addLayout(footer)

        self.nav.currentRowChanged.connect(self.pages.setCurrentIndex)
        self.nav.currentRowChanged.connect(self._on_category)
        self.nav.setCurrentRow(0)
        self.reload()

    # ---- durum -------------------------------------------------------------------------
    def reload(self) -> None:
        self._saved = self._provider.load()
        self._apply(dict(self._saved))

    def _apply(self, values: dict[str, object]) -> None:
        self._values = values
        for key, row in self.rows.items():
            row.set_value(values.get(key))
        self._update_state()

    @property
    def dirty(self) -> bool:
        return any(self._values.get(d.key) != self._saved.get(d.key)
                   for d in SETTINGS if d.editable)

    def _update_state(self) -> None:
        dirty = self.dirty
        self.save_button.setEnabled(dirty)
        self.discard_button.setEnabled(dirty)
        self.state_text.setText(
            tr("Kaydedilmemiş değişiklikler var.") if dirty
            else tr("Tüm değişiklikler kaydedildi  ·  {location}",
                    location=self._provider.location))
        self.state_text.set_status(Status.WARNING if dirty else Status.NEUTRAL)

    def _on_changed(self, key: str, value: object) -> None:
        self._values[key] = value
        self._update_state()

    def saved_values(self) -> dict[str, object]:
        return dict(self._saved)

    def current_refresh_interval(self) -> int:
        value = self._saved.get("refresh_interval_ms", 2000)
        return value if isinstance(value, int) else 2000

    def _on_category(self, index: int) -> None:
        if CATEGORIES[index].key == "startup" and self.boot_hook_row is not None:
            self.boot_hook_row.refresh()

    def select_category(self, key: str) -> None:
        self.nav.setCurrentRow([c.key for c in CATEGORIES].index(key))

    # ---- eylemler ----------------------------------------------------------------------
    def save(self) -> bool:
        try:
            self._provider.save(self._values)
        except (OSError, ValueError, TypeError) as exc:
            self.notify.emit(tr("Ayarlar kaydedilemedi"), str(exc), Status.DANGER)
            return False
        self.reload()
        self.notify.emit(tr("Ayarlar kaydedildi"), "", Status.SUCCESS)
        self.saved.emit(dict(self._saved))
        return True

    def discard(self) -> None:
        self._apply(dict(self._saved))

    def _confirm_reset(self) -> None:
        dlg = ConfirmDialog(tr("Varsayılanlara dönülsün mü?"),
                            tr("Düzenlenebilir tüm ayarlar varsayılan değerlerine döndürülür. "
                            "Kaydet'e basana kadar hiçbir şey kaydedilmez."), tr("Varsayılana dön"),
                            parent=self)
        dlg.accepted.connect(self.reset_to_defaults)
        dlg.open()
        self.last_confirm = dlg

    def reset_to_defaults(self) -> None:
        values = dict(self._values)
        for d in SETTINGS:
            if d.editable:
                values[d.key] = defaults()[d.key]
        self._apply(values)
