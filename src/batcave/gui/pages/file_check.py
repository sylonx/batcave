"""Dosya Denetimi sayfası: dosyanın gerçek türü, şüpheli içerik işaretleri ve
isteğe bağlı VirusTotal sorgusu.

Dosya hiçbir zaman çalıştırılmaz. VirusTotal'e yalnızca parmak izi gönderilir; dosyanın
kendisi yalnızca kullanıcı o dosya için ayrıca onay verirse yüklenir.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import shiboken6
from PySide6.QtCore import Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QVBoxLayout,
    QWidget,
)

from batcave.gui.components.buttons import Button
from batcave.gui.components.cards import Card
from batcave.gui.components.dialogs import ConfirmDialog
from batcave.gui.components.inputs import TextField
from batcave.gui.components.status import Badge
from batcave.gui.components.text import Text
from batcave.gui.data.file_check import FileCheckProvider
from batcave.gui.formatting import format_bytes
from batcave.gui.icons import pixmap
from batcave.gui.pages.common import Page
from batcave.gui.themes import PALETTE, SPACING, Status
from batcave.gui.themes.dark_theme import STATUS_COLOR
from batcave.gui.workers import Task, run_in_background
from batcave.i18n import tr
from batcave.services import virustotal as vt
from batcave.services.file_inspector import FileReport, Level

LEVEL_STATUS = {Level.INFO: Status.INFO, Level.WARNING: Status.WARNING,
                Level.DANGER: Status.DANGER}
LEVEL_ICON = {Level.INFO: "info", Level.WARNING: "triangle-alert", Level.DANGER: "shield-alert"}
DISCLAIMER = tr("Bu denetim bir antivirüs değildir. Dosya açılmaz veya çalıştırılmaz; yalnızca "
                "içeriğindeki bilinen şüpheli işaretlere bakılır. Temiz görünmesi dosyanın "
                "güvenli olduğunu kanıtlamaz.")
UPLOAD_WARNING = tr("Dosya VirusTotal'e yüklenecek. Yüklenen dosyalar VirusTotal'in güvenlik "
                    "ortaklarıyla ve ücretli üyeleriyle paylaşılır ve silinemez. Kişisel veya "
                    "gizli bilgi içeren belgeleri (kimlik, sözleşme, fatura vb.) yüklemeyin.")


def overall(report: FileReport) -> tuple[str, Status]:
    level = report.level
    if level is Level.DANGER:
        return tr("Tehlikeli işaretler var"), Status.DANGER
    if level is Level.WARNING:
        return tr("Dikkat gerektiriyor"), Status.WARNING
    return tr("Şüpheli işaret bulunmadı"), Status.SUCCESS


def verdict_text(verdict: vt.Verdict) -> tuple[str, Status]:
    if verdict.malicious:
        return (tr("{n} / {total} motor zararlı buldu", n=verdict.malicious,
                   total=verdict.engines), Status.DANGER)
    if verdict.suspicious:
        return (tr("{n} / {total} motor şüpheli buldu", n=verdict.suspicious,
                   total=verdict.engines), Status.WARNING)
    return tr("{total} motorun hiçbiri zararlı bulmadı", total=verdict.engines), Status.SUCCESS


class DropZone(QFrame):
    dropped = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setAcceptDrops(True)
        self.setProperty("dropzone", True)
        col = QVBoxLayout(self)
        col.setContentsMargins(SPACING.lg, SPACING.xl, SPACING.lg, SPACING.xl)
        col.setSpacing(SPACING.sm)
        col.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon = QLabel()
        icon.setPixmap(pixmap("file-search", PALETTE.text_secondary, 32))
        col.addWidget(icon, 0, Qt.AlignmentFlag.AlignHCenter)
        title = Text(tr("Denetlenecek dosyayı buraya sürükleyin"), "section-title")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        col.addWidget(title)
        self.choose = Button(tr("Dosya seç"), "primary", "folder-open")
        col.addWidget(self.choose, 0, Qt.AlignmentFlag.AlignHCenter)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802
        urls = event.mimeData().urls()
        if len(urls) == 1 and urls[0].isLocalFile():
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802
        urls = event.mimeData().urls()
        if urls and urls[0].isLocalFile():
            event.acceptProposedAction()
            self.dropped.emit(urls[0].toLocalFile())


class FileCheckPage(Page):
    notify = Signal(str, str, object)
    event_recorded = Signal(str, str)

    def __init__(self, provider: FileCheckProvider) -> None:
        super().__init__(tr("Dosya Denetimi"))
        self._provider = provider
        self.report: FileReport | None = None
        self.lookup_result: vt.Lookup | None = None
        self._task: Task | None = None
        self._vt_task: Task | None = None
        self._busy = False
        self._vt_busy = False
        self._cancel = False

        self.drop = DropZone()
        self.drop.dropped.connect(self.check_file)
        self.drop.choose.clicked.connect(self._choose)
        self.body.addWidget(self.drop)
        self.disclaimer = Text(DISCLAIMER, "caption", wrap=True)
        self.body.addWidget(self.disclaimer)

        self.result_card = Card(tr("Sonuç"))
        self.verdict = Badge("", Status.SUCCESS)
        self.result_card.header.addWidget(self.verdict)
        self.file_name = Text("", "section-title", wrap=True, selectable=True)
        self.result_card.add(self.file_name)
        self.meta = Text("", "secondary", wrap=True)
        self.result_card.add(self.meta)
        self.sha256 = Text("", "mono", wrap=True)
        self.md5 = Text("", "mono", wrap=True)
        self.result_card.add(self.sha256)
        self.result_card.add(self.md5)
        self.findings_box = QVBoxLayout()
        self.findings_box.setSpacing(SPACING.sm)
        self.result_card.add_layout(self.findings_box)
        self.result_card.hide()
        self.body.addWidget(self.result_card)

        self.vt_card = Card("VirusTotal")
        self.vt_badge = Badge("", Status.MUTED)
        self.vt_card.header.addWidget(self.vt_badge)
        self.vt_intro = Text(tr("Dosyanın parmak izi (SHA-256) VirusTotal'de 70'ten fazla "
                                "antivirüs motorunun sonuçlarıyla karşılaştırılır. Parmak izi "
                                "sorgusu dosyanın kendisini göndermez."), "secondary", wrap=True)
        self.vt_card.add(self.vt_intro)
        self.key_field = TextField(
            tr("VirusTotal API anahtarı"), tr("64 karakterlik anahtar"),
            tr("Ücretsiz hesap açıp virustotal.com üzerindeki profilinizden alabilirsiniz "
               "(dakikada 4, günde 500 sorgu; ticari olmayan kullanım). Anahtar yalnızca "
               "sizin okuyabileceğiniz bir dosyada saklanır."), mono=True)
        self.key_field.input.setEchoMode(QLineEdit.EchoMode.Password)
        self.key_field.input.returnPressed.connect(self._save_key)
        self.vt_card.add(self.key_field)
        keys = QHBoxLayout()
        keys.setSpacing(SPACING.sm)
        self.save_key_button = Button(tr("Anahtarı kaydet"), "secondary", "key-round")
        self.save_key_button.clicked.connect(self._save_key)
        self.delete_key_button = Button(tr("Anahtarı sil"), "ghost", "trash-2")
        self.delete_key_button.clicked.connect(self._delete_key)
        keys.addWidget(self.save_key_button)
        keys.addWidget(self.delete_key_button)
        keys.addStretch(1)
        self.vt_card.add_layout(keys)
        self.vt_status = Text("", "body", wrap=True, selectable=True)
        self.vt_card.add(self.vt_status)
        actions = QHBoxLayout()
        actions.setSpacing(SPACING.sm)
        self.lookup_button = Button(tr("Parmak izini sorgula"), "primary", "search")
        self.lookup_button.clicked.connect(self.lookup)
        self.upload_button = Button(tr("Dosyayı yükle ve tara"), "secondary", "upload")
        self.upload_button.clicked.connect(self.upload)
        self.cancel_button = Button(tr("Beklemeyi durdur"), "ghost")
        self.cancel_button.clicked.connect(self._stop_waiting)
        self.report_button = Button(tr("Raporu aç"), "ghost", "external-link")
        self.report_button.clicked.connect(self._open_report)
        for b in (self.lookup_button, self.upload_button, self.cancel_button,
                  self.report_button):
            actions.addWidget(b)
        actions.addStretch(1)
        self.vt_card.add_layout(actions)
        self.body.addWidget(self.vt_card)
        self.body.addStretch(1)
        self._update_key_state()
        self._update_vt_buttons()

    def _choose(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, tr("Denetlenecek dosyayı seçin"))
        if path:
            self.check_file(path)

    def check_file(self, path: str | Path) -> None:
        if self._busy:
            return
        self._busy = True
        self.lookup_result = None
        target = Path(path)
        self.drop.choose.setEnabled(False)
        self.vt_status.setText("")
        self.vt_badge.setText("")
        self.result_card.show()
        self.file_name.setText(target.name)
        self.meta.setText(tr("Denetleniyor..."))
        self.verdict.setText("")
        self._clear_findings()
        self._update_vt_buttons()
        self._task = run_in_background(lambda: self._provider.inspect(target),
                                       self._on_report, self._on_failed)

    def _on_failed(self, exc: Exception) -> None:
        if not shiboken6.isValid(self):
            return
        self._busy = False
        self.drop.choose.setEnabled(True)
        self.report = None
        self.meta.setText(tr("Dosya okunamadı: {exc}", exc=exc))
        self.verdict.setText(tr("Okunamadı"))
        self.verdict.set_status(Status.MUTED)
        self._update_vt_buttons()

    def _on_report(self, report: FileReport) -> None:
        if not shiboken6.isValid(self):
            return
        self._busy = False
        self.drop.choose.setEnabled(True)
        self.report = report
        text, status = overall(report)
        self.verdict.setText(text)
        self.verdict.set_status(status)
        self.file_name.setText(report.path.name)
        ext = f".{report.extension}" if report.extension else tr("yok")
        self.meta.setText(tr("Gerçek tür: {kind}  ·  Uzantı: {ext}  ·  Boyut: {size}",
                             kind=report.kind_label, ext=ext, size=format_bytes(report.size)))
        self.sha256.setText(f"SHA-256  {report.sha256}")
        self.md5.setText(f"MD5  {report.md5}")
        self._clear_findings()
        findings = sorted(report.findings, key=lambda f: -f.level)
        if not findings:
            findings_text = Text(tr("Bilinen şüpheli işaretlerden hiçbiri bulunmadı."),
                                 "secondary", wrap=True)
            self.findings_box.addWidget(findings_text)
        for f in findings:
            self.findings_box.addWidget(self._finding_row(f.level, f.title, f.detail))
        self._update_vt_buttons()

    def _finding_row(self, level: Level, title: str, detail: str) -> QWidget:
        row = QWidget()
        row.setProperty("surface", "transparent")
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACING.sm)
        icon = QLabel()
        icon.setPixmap(pixmap(LEVEL_ICON[level], STATUS_COLOR[LEVEL_STATUS[level]], 18))
        layout.addWidget(icon, 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(2)
        head = Text(title, "label", LEVEL_STATUS[level], wrap=True)
        col.addWidget(head)
        if detail:
            col.addWidget(Text(detail, "caption", wrap=True, selectable=True))
        layout.addLayout(col, 1)
        return row

    def _clear_findings(self) -> None:
        while self.findings_box.count():
            item = self.findings_box.takeAt(0)
            w = item.widget() if item is not None else None
            if w is not None:
                w.deleteLater()

    def _update_key_state(self) -> None:
        try:
            has = self._provider.has_key()
        except OSError as exc:
            has = False
            self.key_field.set_error(tr("Anahtar dosyası okunamadı: {exc}", exc=exc))
        self.delete_key_button.setVisible(has)
        saved = tr("Kayıtlı (değiştirmek için yenisini girin)")
        self.key_field.input.setPlaceholderText(saved if has else tr("64 karakterlik anahtar"))
        self._has_key = has

    def _update_vt_buttons(self) -> None:
        ready = self.report is not None and not self._busy
        self.lookup_button.setEnabled(ready and self._has_key and not self._vt_busy)
        unknown = self.lookup_result is not None and not self.lookup_result.known
        self.upload_button.setVisible(unknown and not self._vt_busy)
        self.upload_button.setEnabled(ready and self._has_key and unknown)
        self.cancel_button.setVisible(self._vt_busy and unknown)
        known = self.lookup_result is not None and self.lookup_result.known
        self.report_button.setVisible(known)
        if not self._has_key:
            self.lookup_button.setToolTip(tr("Önce VirusTotal API anahtarını kaydedin."))
        else:
            self.lookup_button.setToolTip("")

    def _save_key(self) -> None:
        key = self.key_field.text().strip()
        try:
            self._provider.save_key(key)
        except vt.InvalidKeyError as exc:
            self.key_field.set_error(str(exc))
            return
        except OSError as exc:
            self.key_field.set_error(tr("Anahtar kaydedilemedi: {exc}", exc=exc))
            return
        self.key_field.input.clear()
        self.key_field.set_error(None)
        self._update_key_state()
        self._update_vt_buttons()
        self.notify.emit(tr("VirusTotal anahtarı kaydedildi"), "", Status.SUCCESS)

    def _delete_key(self) -> None:
        dlg = ConfirmDialog(tr("Anahtar silinsin mi?"),
                            tr("Kayıtlı VirusTotal API anahtarı bu bilgisayardan silinecek."),
                            tr("Sil"), danger=True, parent=self)
        if not dlg.exec():
            return
        try:
            self._provider.delete_key()
        except OSError as exc:
            self.key_field.set_error(tr("Anahtar silinemedi: {exc}", exc=exc))
            return
        self._update_key_state()
        self._update_vt_buttons()

    def lookup(self) -> None:
        if self.report is None or self._vt_busy:
            return
        sha = self.report.sha256
        self._start_vt(tr("VirusTotal sorgulanıyor..."))
        self._vt_task = run_in_background(lambda: self._provider.lookup(sha),
                                          self._on_lookup, self._on_vt_failed)

    def confirm_upload(self, report: FileReport) -> bool:
        dlg = ConfirmDialog(tr("Dosya VirusTotal'e yüklensin mi?"), UPLOAD_WARNING,
                            tr("Yükle"), danger=True,
                            details=tr("{name}  ·  {size}", name=report.path.name,
                                       size=format_bytes(report.size)),
                            parent=self)
        return bool(dlg.exec())

    def upload(self) -> None:
        report = self.report
        if report is None or self._vt_busy:
            return
        if not self.confirm_upload(report):
            return
        self._cancel = False
        self._start_vt(tr("Dosya yükleniyor ve taranıyor; bu birkaç dakika sürebilir..."))
        self.event_recorded.emit(tr("Dosya VirusTotal'e yüklendi: {name}", name=report.path.name),
                                 tr("Yüklendi"))
        path, sha = report.path, report.sha256
        self._vt_task = run_in_background(
            lambda: self._provider.upload_and_wait(path, sha, lambda: self._cancel),
            self._on_uploaded, self._on_vt_failed)

    def _stop_waiting(self) -> None:
        self._cancel = True
        self.cancel_button.setEnabled(False)

    def _start_vt(self, text: str) -> None:
        self._vt_busy = True
        self.vt_status.setText(text)
        self.vt_status.set_status(Status.NEUTRAL)
        self.vt_badge.setText("")
        self.cancel_button.setEnabled(True)
        self._update_vt_buttons()

    def _finish_vt(self) -> bool:
        if not shiboken6.isValid(self):
            return False
        self._vt_busy = False
        return True

    def _on_vt_failed(self, exc: Exception) -> None:
        if not self._finish_vt():
            return
        self.vt_status.setText(str(exc))
        self.vt_status.set_status(Status.DANGER)
        self.vt_badge.setText(tr("Hata"))
        self.vt_badge.set_status(Status.DANGER)
        self._update_vt_buttons()
        if isinstance(exc, vt.InvalidKeyError):
            self.key_field.set_error(str(exc))

    def _on_lookup(self, result: vt.Lookup) -> None:
        if not self._finish_vt():
            return
        self._show_lookup(result)

    def _on_uploaded(self, result: vt.Lookup) -> None:
        if not self._finish_vt():
            return
        if result.known:
            self._show_lookup(result)
            return
        self.lookup_result = vt.Lookup(result.sha256, None)
        self.vt_status.setText(tr("Analiz henüz bitmedi. Birkaç dakika sonra \"Parmak izini "
                                  "sorgula\" ile sonucu görebilirsiniz."))
        self.vt_status.set_status(Status.WARNING)
        self.vt_badge.setText(tr("Bekliyor"))
        self.vt_badge.set_status(Status.WARNING)
        self._update_vt_buttons()
        self.upload_button.setVisible(False)

    def _show_lookup(self, result: vt.Lookup) -> None:
        if self.report is None or result.sha256 != self.report.sha256:
            return
        self.lookup_result = result
        verdict = result.verdict
        if verdict is None:
            self.vt_status.setText(tr("Bu dosya VirusTotal'de daha önce hiç taranmamış. "
                                      "İsterseniz dosyayı yükleyerek taratabilirsiniz."))
            self.vt_status.set_status(Status.NEUTRAL)
            self.vt_badge.setText(tr("Bilinmiyor"))
            self.vt_badge.set_status(Status.MUTED)
            self._update_vt_buttons()
            return
        text, status = verdict_text(verdict)
        lines = [text]
        if verdict.threat_label:
            lines.append(tr("Tehdit adı: {label}", label=verdict.threat_label))
        if verdict.type_description:
            lines.append(tr("VirusTotal'e göre tür: {kind}", kind=verdict.type_description))
        if verdict.last_analysis:
            when = datetime.fromtimestamp(verdict.last_analysis).strftime("%d.%m.%Y %H:%M")
            lines.append(tr("Son tarama: {when}", when=when))
        self.vt_status.setText("\n".join(lines))
        self.vt_status.set_status(status)
        self.vt_badge.setText(tr("Zararlı") if status is Status.DANGER else
                              tr("Şüpheli") if status is Status.WARNING else tr("Temiz"))
        self.vt_badge.set_status(status)
        self._update_vt_buttons()

    def _open_report(self) -> None:
        if self.lookup_result is not None and self.lookup_result.verdict is not None:
            QDesktopServices.openUrl(QUrl(self.lookup_result.verdict.link))
