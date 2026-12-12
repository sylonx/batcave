"""Modal diyaloglar: Dialog (baslik/govde/alt bar) ve ConfirmDialog (kritik işlemler)."""

from __future__ import annotations

from PySide6.QtCore import QRect, Qt
from PySide6.QtGui import QGuiApplication, QShowEvent
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QScrollArea,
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

        self._header = header
        body = QWidget()
        body.setProperty("surface", "transparent")
        self.body = QVBoxLayout(body)
        self.body.setContentsMargins(SPACING.xl, SPACING.lg, SPACING.xl, SPACING.lg)
        self.body.setSpacing(SPACING.md)
        self._body_widget = body
        self.body_scroll = QScrollArea()
        self.body_scroll.setWidget(body)
        self.body_scroll.setWidgetResizable(True)
        self.body_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.body_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.body_scroll.setProperty("surface", "transparent")
        self.body_scroll.viewport().setProperty("surface", "transparent")
        root.addWidget(self.body_scroll, 1)

        footer = QFrame()
        footer.setProperty("dialog-section", "footer")
        self.footer = QHBoxLayout(footer)
        self.footer.setContentsMargins(SPACING.xl, SPACING.md, SPACING.xl, SPACING.md)
        self.footer.setSpacing(SPACING.sm)
        self.footer.addStretch(1)
        self._footer_frame = footer
        root.addWidget(footer)

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802
        super().showEvent(event)
        self.fit_height()

    def available_geometry(self) -> QRect:
        """Diyaloğun açıldığı ekranın kullanılabilir alanı (görev çubuğu hariç)."""
        host = self.parentWidget()
        screen = (host.screen() if host is not None else None) or self.screen() or \
            QGuiApplication.primaryScreen()
        return screen.availableGeometry() if screen is not None else QRect(0, 0, 1920, 1080)

    def fit_height(self) -> None:
        """İçerik kadar uzar ama ekranın kullanılabilir yüksekliğini geçmez; sığmayan gövde
        kaydırılır, başlık ve düğmeler (Kuralı ekle / Vazgeç) her zaman görünür kalır."""
        body_layout = self._body_widget.layout()
        if body_layout is None:
            return
        body_layout.activate()
        inner = self.width() - self.body_scroll.verticalScrollBar().sizeHint().width()
        needed = (self._header.sizeHint().height() + self._footer_frame.sizeHint().height()
                  + body_layout.totalHeightForWidth(max(inner, 1)) + 2)
        area = self.available_geometry()
        limit = max(240, area.height() - 2 * SPACING.lg)
        height = min(max(needed, self.height() if self.isVisible() else needed), limit)
        if height != self.height():
            self.resize(self.width(), height)
        self.keep_on_screen()

    def keep_on_screen(self) -> None:
        """Diyalog ekranın dışına ya da görev çubuğunun altına taşmasın."""
        if not self.isVisible():
            return
        area = self.available_geometry()
        frame = self.frameGeometry()
        x = min(max(frame.left(), area.left()), max(area.left(), area.right() - frame.width()))
        y = min(max(frame.top(), area.top()), max(area.top(), area.bottom() - frame.height()))
        if (x, y) != (frame.left(), frame.top()):
            self.move(x, y)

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
