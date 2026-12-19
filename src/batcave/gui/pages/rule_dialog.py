"""Kural ekleme / duzenleme / goruntuleme modali.

Alanlar canli dogrulanir (``core.validation`` - backend ile aynı kurallar). Kaydet
butonu yalnızca form gecerliyken acilir. Uzak erişimi kesebilecek kurallarda
formun üstünde kalıcı uyarı gösterilir.
"""

from __future__ import annotations

from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QVBoxLayout, QWidget

from batcave.core.errors import ValidationError
from batcave.core.validation import (
    normalize_address,
    normalize_ports,
    validate_description,
    validate_name,
    validate_rule,
)
from batcave.gui.components.buttons import Button, IconButton
from batcave.gui.components.dialogs import Dialog
from batcave.gui.components.inputs import Dropdown, TextField, ToggleSwitch
from batcave.gui.components.panels import Banner
from batcave.gui.components.text import Text
from batcave.gui.components.toolbar import SegmentedControl
from batcave.gui.data.rules import risk_warning, system_rule_summary
from batcave.gui.themes import SPACING, Status
from batcave.i18n import tr
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol

_DIRS = (Direction.INBOUND, Direction.OUTBOUND)
_ACTS = (Action.ALLOW, Action.BLOCK)
_PROTOS = (Protocol.TCP, Protocol.UDP, Protocol.ANY)
_PROTO_TEXT = ("TCP", "UDP", tr("Tümü (TCP + UDP + diğer)"))


class RuleDialog(Dialog):
    """``rule`` verilirse duzenleme, ``read_only`` ise yalnızca goruntuleme."""

    def __init__(self, rule: FirewallRule | None = None, *, supports_program: bool = True,
                 program_note: str = "", supports_disable: bool = True,
                 disable_note: str = "", read_only: bool = False, duplicate: bool = False,
                 draft: bool = False, supports_logging: bool = False, logging_note: str = "",
                 parent: QWidget | None = None) -> None:
        """``draft``: önceden doldurulmuş YENİ kural (ör. bağlantıdan "IP'yi engelle")."""
        if read_only:
            title = tr("Kural ayrıntıları")
        elif rule is not None and not duplicate and not draft:
            title = tr("Kuralı düzenle")
        else:
            title = tr("Yeni kural")
        super().__init__(title, parent, width=620)
        self._original = rule
        self._read_only = read_only

        self.risk = Banner("", "", Status.WARNING)
        self.risk.setVisible(False)
        self._risk_text = ""
        self._risk_dismissed = False
        self.risk_close = IconButton("x", tr("Uyarıyı kapat"))
        self.risk_close.clicked.connect(self.dismiss_risk)
        self.risk.add_action(self.risk_close)
        self.body.addWidget(self.risk)
        if read_only and rule is not None and not rule.managed:
            self.body.addWidget(Banner(
                tr("Sistem kuralı (salt-okunur)"),
                tr("Bu kural Batcave tarafından oluşturulmadı; Batcave sistem kurallarını "
                "değiştirmez. Benzerini Batcave kuralı olarak oluşturmak için "
                "'Kopyasını oluştur'u kullanın.\n") + system_rule_summary(rule), Status.INFO))

        self.name = TextField(tr("Kural adı"), tr("Örn. SSH sadece yerel ağ"))
        self.description = TextField(tr("Açıklama (isteğe bağlı)"), "")
        self.body.addWidget(self.name)

        seg_row = QHBoxLayout()
        seg_row.setSpacing(SPACING.lg)
        self.direction = SegmentedControl([tr("Gelen"), tr("Giden")])
        self.action = SegmentedControl([tr("İzin ver"), tr("Engelle")])
        seg_row.addLayout(self._labelled(tr("Yön"), self.direction))
        seg_row.addLayout(self._labelled(tr("Eylem"), self.action))
        self.protocol = Dropdown(_PROTO_TEXT)
        seg_row.addLayout(self._labelled(tr("Protokol"), self.protocol), 1)
        self.body.addLayout(seg_row)

        grid = QGridLayout()
        grid.setHorizontalSpacing(SPACING.lg)
        grid.setVerticalSpacing(SPACING.sm)
        self.local_ports = TextField(tr("Yerel port"), tr("Örn. 22 veya 8000-8080"),
                                     tr("Boş = tüm portlar"), mono=True)
        self.remote_ports = TextField(tr("Uzak port"), tr("Örn. 443"), tr("Boş = tüm portlar"),
                                      mono=True)
        self.source = TextField(tr("Kaynak IP / CIDR"), tr("Örn. 192.168.1.0/24"),
                                tr("Boş = herhangi"),
                                mono=True)
        self.destination = TextField(tr("Hedef IP / CIDR"), tr("Örn. 10.0.0.5"),
                                     tr("Boş = herhangi"),
                                     mono=True)
        grid.addWidget(self.source, 0, 0)
        grid.addWidget(self.destination, 0, 1)
        grid.addWidget(self.local_ports, 1, 0)
        grid.addWidget(self.remote_ports, 1, 1)
        self.body.addLayout(grid)

        self.program = TextField(
            tr("Uygulama yolu (isteğe bağlı)"),
            tr(r"Örn. C:\Program Files\App\app.exe"),
            tr("Yalnızca bu uygulamanın trafiğine uygulanır.") if supports_program
            else (program_note or tr("Bu platformda desteklenmiyor.")), mono=True)
        self.program.input.setEnabled(supports_program)
        self.body.addWidget(self.program)
        self.body.addWidget(self.description)

        en_row = QHBoxLayout()
        en_row.setSpacing(SPACING.sm)
        self.enabled = ToggleSwitch(True)
        self.enabled.setEnabled(supports_disable)
        en_col = QVBoxLayout()
        en_col.setSpacing(0)
        en_col.addWidget(Text(tr("Kural etkin")))
        self.enabled_note = Text(disable_note if not supports_disable else
                                 tr("Devre dışı kurallar saklanır ama uygulanmaz."), "caption",
                                 wrap=True)
        en_col.addWidget(self.enabled_note)
        en_row.addWidget(self.enabled)
        en_row.addLayout(en_col, 1)
        self.body.addLayout(en_row)

        log_row = QHBoxLayout()
        log_row.setSpacing(SPACING.sm)
        self.log = ToggleSwitch(False)
        self.log.setEnabled(supports_logging and not read_only)
        log_col = QVBoxLayout()
        log_col.setSpacing(0)
        log_col.addWidget(Text(tr("Eşleşen bağlantıları kaydet") if supports_logging
                               else tr("Bağlantı kaydı (Windows güvenlik duvarı günlüğü)")))
        self.log_note = Text(
            tr("Yeni bağlantılar Güvenlik Olayları sayfasında görünür (saniyede en fazla 10 "
               "kayıt).")
            if supports_logging else (logging_note or tr("Bu platformda kural bazında kayıt yok.")),
            "caption", wrap=True)
        log_col.addWidget(self.log_note)
        log_row.addWidget(self.log)
        log_row.addLayout(log_col, 1)
        self.log.setVisible(supports_logging)
        self.body.addLayout(log_row)

        self.lifetime_row = QWidget()
        self.lifetime_row.setProperty("surface", "transparent")
        life_row = QHBoxLayout(self.lifetime_row)
        life_row.setContentsMargins(0, 0, 0, 0)
        life_row.setSpacing(SPACING.md)
        self.lifetime = SegmentedControl([tr("Kalıcı"), tr("Geçici")])
        self.lifetime.setToolTip(tr("Geçici kural bilgisayar yeniden başlatılınca silinir."))
        life_col = QVBoxLayout()
        life_col.setSpacing(0)
        life_col.addWidget(Text(tr("Süre")))
        self.lifetime_note = Text("", "caption", wrap=True)
        life_col.addWidget(self.lifetime_note)
        life_row.addWidget(self.lifetime)
        life_row.addLayout(life_col, 1)
        self.body.addWidget(self.lifetime_row)
        self.lifetime_row.setVisible(rule is None or rule.managed or not read_only)

        self.form_error = Text("", "error-text", wrap=True)
        self.form_error.setVisible(False)
        self.body.addWidget(self.form_error)
        self.body.addStretch(1)

        if read_only:
            self.close_button = self.add_button(Button(tr("Kapat"), "secondary"), primary=True)
            self.close_button.clicked.connect(self.reject)
            self.duplicate_button = self.add_button(Button(tr("Kopyasını oluştur"), "ghost",
                                                           "plus"))
            self.duplicate_button.clicked.connect(lambda: self.done(2))
        else:
            cancel = self.add_button(Button(tr("Vazgeç"), "secondary"))
            cancel.clicked.connect(self.reject)
            self.save = self.add_button(
                Button(tr("Kuralı ekle") if title == tr("Yeni kural")
                       else tr("Değişiklikleri kaydet"), "primary", "check"), primary=True)
            self.save.clicked.connect(self._on_save)

        if rule is not None:
            self._load(rule, duplicate)
        if draft:
            self._original = None
        for field in (self.name, self.description, self.local_ports, self.remote_ports,
                      self.source, self.destination, self.program):
            field.input.textChanged.connect(self._validate)
            field.input.setReadOnly(read_only)
        self.direction.changed.connect(self._validate)
        self.action.changed.connect(self._validate)
        self._log_touched = rule is not None and not draft
        self.log.clicked.connect(lambda: setattr(self, "_log_touched", True))
        self.action.changed.connect(self._default_log)
        self._default_log()
        self.protocol.currentIndexChanged.connect(self._validate)
        self.enabled.toggled.connect(self._validate)
        self.lifetime.changed.connect(self._validate)
        if read_only:
            for w in (self.direction, self.action, self.protocol, self.enabled, self.lifetime):
                w.setEnabled(False)
        self._touched: set[TextField] = set()
        for field in (self.name, self.local_ports, self.remote_ports, self.source,
                      self.destination, self.program, self.description):
            field.input.textEdited.connect(lambda _t, f=field: self._touched.add(f))
        self._validate()
        self.name.input.setFocus()

    def _default_log(self, *_: object) -> None:
        """Yeni engelleme kurallarında kayıt varsayılan olarak açık: engellenenler görünsün."""
        if self._log_touched or not self.log.isEnabled():
            return
        self.log.setChecked(_ACTS[self.action.value] is Action.BLOCK)

    @staticmethod
    def _labelled(label: str, widget: QWidget) -> QVBoxLayout:
        col = QVBoxLayout()
        col.setSpacing(SPACING.xs)
        col.addWidget(Text(label, "label"))
        col.addWidget(widget)
        return col

    def _load(self, rule: FirewallRule, duplicate: bool) -> None:
        self.name.input.setText(f"{rule.name} (kopya)" if duplicate else rule.name)
        self.description.input.setText(rule.description)
        if rule.direction in _DIRS:
            self.direction.set_value(_DIRS.index(rule.direction))
        if rule.action in _ACTS:
            self.action.set_value(_ACTS.index(rule.action))
        if rule.protocol in _PROTOS:
            self.protocol.setCurrentIndex(_PROTOS.index(rule.protocol))
        self.local_ports.input.setText(rule.local_ports)
        self.remote_ports.input.setText(rule.remote_ports)
        self.source.input.setText(rule.source)
        self.destination.input.setText(rule.destination)
        if self.program.input.isEnabled() or self._read_only:
            self.program.input.setText(rule.program_path)
        self.enabled.setChecked(rule.enabled if self.enabled.isEnabled() else True)
        self.lifetime.set_value(1 if rule.temporary else 0)
        self.log.setChecked(rule.log and self.log.isEnabled() or (self._read_only and rule.log))

    def current_rule(self) -> FirewallRule:
        """Formdaki ham değerler (dogrulanmamis)."""
        return FirewallRule(
            name=self.name.text().strip(),
            direction=_DIRS[self.direction.value],
            action=_ACTS[self.action.value],
            protocol=_PROTOS[self.protocol.currentIndex()],
            local_ports=self.local_ports.text().strip(),
            remote_ports=self.remote_ports.text().strip(),
            source=self.source.text().strip(),
            destination=self.destination.text().strip(),
            program_path=self.program.text().strip() if self.program.input.isEnabled() else "",
            description=self.description.text().strip(),
            enabled=self.enabled.isChecked(),
            temporary=self.lifetime.value == 1,
            log=self.log.isChecked() and self.log.isEnabled(),
            id=self._original.id if self._original is not None else None,
            managed=True,
        )

    def _check(self, field: TextField, fn: object, value: str) -> bool:
        try:
            fn(value)  # type: ignore[operator]
        except ValidationError as exc:
            show = field in getattr(self, "_touched", set()) or bool(value)
            field.set_error(str(exc) if show else None)
            return False
        field.set_error(None)
        return True

    def _validate(self, *_: object) -> bool:
        ok = True
        ok &= self._check(self.name, validate_name, self.name.text())
        ok &= self._check(self.description, validate_description, self.description.text())
        ok &= self._check(self.local_ports, normalize_ports, self.local_ports.text())
        ok &= self._check(self.remote_ports, normalize_ports, self.remote_ports.text())
        ok &= self._check(self.source, normalize_address, self.source.text())
        ok &= self._check(self.destination, normalize_address, self.destination.text())
        form_error = ""
        if ok:
            try:
                validate_rule(self.current_rule())
            except ValidationError as exc:
                form_error = str(exc)
                ok = False
        self.lifetime_note.setText(
            tr("Bilgisayar yeniden başlatılınca silinir. Deneme veya kısa süreli engeller için.")
            if self.lifetime.value == 1 else
            tr("Yeniden başlatmadan sonra da uygulanır; siz silene kadar kalır."))
        self.form_error.setText(form_error)
        self.form_error.setVisible(bool(form_error))
        warning = risk_warning(self.current_rule()) if not self._read_only else ""
        self.risk.set_content(tr("Dikkat: bağlantınız kesilebilir"), warning, Status.WARNING)
        if warning != self._risk_text:
            self._risk_text = warning
            self._risk_dismissed = False
        show = bool(warning) and not self._risk_dismissed
        if self.risk.isHidden() == show:
            self.risk.setVisible(show)
            self.fit_height()
        if not self._read_only:
            self.save.setEnabled(ok)
        return ok

    def dismiss_risk(self) -> None:
        """Uyarıyı gizler; kural yine riskli sayılır ve eklerken onay istenir."""
        self._risk_dismissed = True
        self.risk.setVisible(False)

    @property
    def is_risky(self) -> bool:
        return self.risk.isVisible() or bool(risk_warning(self.current_rule()))

    def _on_save(self) -> None:
        if self._validate():
            self.accept()

    def result_rule(self) -> FirewallRule:
        """Dogrulanmis ve normallestirilmis kural."""
        return validate_rule(self.current_rule())
