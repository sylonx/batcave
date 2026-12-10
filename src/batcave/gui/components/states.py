"""Boş / yükleniyor / hata durumları için tek tip görünüm."""

from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QStackedLayout, QVBoxLayout, QWidget

from batcave.gui.components.buttons import Button
from batcave.gui.components.progress import Spinner
from batcave.gui.components.text import Text
from batcave.gui.icons import pixmap
from batcave.gui.themes import PALETTE, SPACING
from batcave.i18n import tr


class ViewState(StrEnum):
    CONTENT = "content"
    EMPTY = "empty"
    LOADING = "loading"
    ERROR = "error"


class StateMessage(QWidget):
    """Ortalanmis ikon + baslik + açıklama + isteğe bağlı eylem."""

    def __init__(self, icon_name: str, title: str, message: str = "",
                 action_text: str = "", on_action: Callable[[], None] | None = None,
                 icon_color: str = PALETTE.text_muted, loading: bool = False,
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("surface", "transparent")
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setSpacing(SPACING.sm)
        if loading:
            visual: QWidget = Spinner(32)
        else:
            visual = QLabel()
            visual.setPixmap(pixmap(icon_name, icon_color, 32))
        layout.addWidget(visual, 0, Qt.AlignmentFlag.AlignHCenter)
        self.title = Text(title, "section-title")
        self.title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.message = Text(message, "secondary", wrap=True)
        self.message.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.message.setVisible(bool(message))
        layout.addWidget(self.title)
        layout.addWidget(self.message)
        self.action: Button | None = None
        if action_text:
            self.action = Button(action_text, "secondary")
            if on_action:
                self.action.clicked.connect(on_action)
            layout.addSpacing(SPACING.sm)
            layout.addWidget(self.action, 0, Qt.AlignmentFlag.AlignHCenter)


class StatefulView(QWidget):
    """İçerik ile boş/yükleniyor/hata gorunumleri arasında gecis yapar."""

    def __init__(self, content: QWidget, empty_title: str = tr("Kayıt yok"),
                 empty_message: str = "", on_retry: Callable[[], None] | None = None,
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setProperty("surface", "transparent")
        self._stack = QStackedLayout(self)
        self.content = content
        self.empty = StateMessage("inbox", empty_title, empty_message)
        self.loading = StateMessage("loader-circle", tr("Yükleniyor..."), loading=True)
        self.error = StateMessage("circle-alert", tr("Bir hata oluştu"), "",
                                  tr("Tekrar dene") if on_retry else "", on_retry,
                                  icon_color=PALETTE.danger)
        self._views = {
            ViewState.CONTENT: content, ViewState.EMPTY: self.empty,
            ViewState.LOADING: self.loading, ViewState.ERROR: self.error,
        }
        for w in self._views.values():
            self._stack.addWidget(w)
        self.state = ViewState.CONTENT

    def set_state(self, state: ViewState, message: str = "") -> None:
        if state is ViewState.ERROR:
            self.error.message.setText(message)
            self.error.message.setVisible(bool(message))
        self._stack.setCurrentWidget(self._views[state])
        self.state = state
