"""Modal diyaloglar: Dialog (baslik/govde/alt bar) ve ConfirmDialog (kritik işlemler)."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QShowEvent
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QVBoxLayout,
    QWidget,
)

from batcave.gui.components.buttons import Button, IconButton
from batcave.gui.components.inputs import TextField
from batcave.gui.components.text import Text
from batcave.gui.icons import pixmap
from batcave.gui.themes import SPACING, Status
from batcave.gui.themes.dark_theme import STATUS_COLOR
from batcave.i18n import tr


class Dialog(QDialog):
    """Ortak modal kabugu. Esc kapatir, birincil buton Enter ile çalışır."""

    def __init__(self, title: str, parent: QWidget | None = None, width: int = 480) -> None:
        super().__init__(parent)
        self.setModal(True)
        self.setWindowTitle(title)
        self.setMinimumWidth(width)
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        header = QFrame()
        header.setProperty("dialog-section", "header")
        hl = QHBoxLayout(header)
        hl.setContentsMargins(SPACING.xl, SPACING.lg, SPACING.md, SPACING.lg)
        self.title_label = Text(title, "section-title")
        hl.addWidget(self.title_label, 1)
        close = IconButton("x", tr("Kapat"))
        close.clicked.connect(self.reject)
        hl.addWidget(close)
        root.addWidget(header)

        body = QWidget()
        body.setProperty("surface", "transparent")
        self.body = QVBoxLayout(body)
        self.body.setContentsMargins(SPACING.xl, SPACING.lg, SPACING.xl, SPACING.lg)
        self.body.setSpacing(SPACING.md)
        root.addWidget(body, 1)

        footer = QFrame()
        footer.setProperty("dialog-section", "footer")
        self.footer = QHBoxLayout(footer)
        self.footer.setContentsMargins(SPACING.xl, SPACING.md, SPACING.xl, SPACING.md)
        self.footer.setSpacing(SPACING.sm)
        self.footer.addStretch(1)
        root.addWidget(footer)

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802
        super().showEvent(event)
        self.fit_height()

    def fit_height(self) -> None:
        """Satır kaydıran metinler (uzun açıklama/uyarı) kesilmesin: yüksekliği genişliğe
        göre hesapla (Qt, sarmalanan etiketlerin yüksekliğini sizeHint'te hesaba katmaz)."""
        lay = self.layout()
        if lay is None:
            return
        lay.activate()
        needed = lay.totalHeightForWidth(self.width())
        if needed > self.height():
            self.resize(self.width(), needed)

    def add_button(self, button: Button, primary: bool = False) -> Button:
        self.footer.addWidget(button)
        if primary:
            button.setDefault(True)
        return button


class ConfirmDialog(Dialog):
    """Kritik işlem onayı.

    * İptal butonu varsayılan odaktır; yanlislikla Enter onaylamaz.
    * ``danger=True`` kırmızı onay butonu ve uyarı ikonu kullanır.
    * ``require_text`` verilirse kullanıcı bu metni yazmadan onay butonu acilmaz
      (or. tüm kuralları silme).
    """

    def __init__(self, title: str, message: str, confirm_text: str = tr("Onayla"),
                 danger: bool = False, details: str = "", require_text: str = "",
                 parent: QWidget | None = None) -> None:
        super().__init__(title, parent, width=460)
        row = QHBoxLayout()
        row.setSpacing(SPACING.md)
        status = Status.DANGER if danger else Status.WARNING
        ic = QLabel()
        ic.setPixmap(pixmap("triangle-alert", STATUS_COLOR[status], 24))
        row.addWidget(ic, 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        self.message = Text(message, wrap=True)
        col.addWidget(self.message)
        self.details = Text(details, "secondary", wrap=True)
        self.details.setVisible(bool(details))
        col.addWidget(self.details)
        row.addLayout(col, 1)
        self.body.addLayout(row)

        self.cancel = self.add_button(Button(tr("Vazgeç"), "secondary"))
        self.cancel.clicked.connect(self.reject)
        self.confirm = self.add_button(Button(confirm_text, "danger" if danger else "primary"))
        self.confirm.clicked.connect(self.accept)
        self.cancel.setDefault(True)
        self.cancel.setFocus()

        self.guard: TextField | None = None
        if require_text:
            self.guard = TextField(tr('Onaylamak için "{require_text}" yazın',
                                      require_text=require_text), require_text)
            self.body.addWidget(self.guard)
            self.confirm.setEnabled(False)
            self.guard.input.textChanged.connect(
                lambda t: self.confirm.setEnabled(t.strip() == require_text)
            )
