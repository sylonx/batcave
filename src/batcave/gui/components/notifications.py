"""Bildirim toast'ları: sag ustte, otomatik kapanan, ust uste dizilen mesajlar."""

from __future__ import annotations

from PySide6.QtCore import QEvent, QObject, QPropertyAnimation, Qt, QTimer
from PySide6.QtWidgets import (
    QFrame,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QVBoxLayout,
    QWidget,
)

from batcave.gui.components.buttons import IconButton
from batcave.gui.components.text import Text
from batcave.gui.icons import pixmap
from batcave.gui.motion import duration
from batcave.gui.themes import MOTION, SPACING, Status
from batcave.gui.themes.dark_theme import STATUS_COLOR
from batcave.i18n import tr

_ICONS = {Status.SUCCESS: "circle-check", Status.WARNING: "triangle-alert",
          Status.DANGER: "circle-x", Status.INFO: "info"}


class Toast(QFrame):
    def __init__(self, title: str, message: str, status: Status, parent: QWidget) -> None:
        super().__init__(parent)
        self.setProperty("toast", True)
        self.setProperty("status", status.value)
        self.setFixedWidth(340)
        row = QHBoxLayout(self)
        row.setContentsMargins(SPACING.md, SPACING.md, SPACING.sm, SPACING.md)
        row.setSpacing(SPACING.sm)
        ic = QLabel()
        ic.setPixmap(pixmap(_ICONS.get(status, "info"), STATUS_COLOR[status], 18))
        row.addWidget(ic, 0, Qt.AlignmentFlag.AlignTop)
        texts = QVBoxLayout()
        texts.setSpacing(SPACING.xxs)
        texts.addWidget(Text(title, "label"))
        if message:
            texts.addWidget(Text(message, "secondary", wrap=True))
        row.addLayout(texts, 1)
        close = IconButton("x", tr("Kapat"))
        close.setFixedSize(24, 24)
        close.clicked.connect(self.dismiss)
        row.addWidget(close, 0, Qt.AlignmentFlag.AlignTop)
        self._fx = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self._fx)
        self._anim = QPropertyAnimation(self._fx, b"opacity", self)
        self._anim.setDuration(MOTION.normal)

    def appear(self, timeout_ms: int) -> None:
        self._anim.setDuration(duration(MOTION.normal))
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(1.0)
        self._anim.start()
        self.show()
        if timeout_ms > 0:
            QTimer.singleShot(timeout_ms, self.dismiss)

    def dismiss(self) -> None:
        if not self.isVisible():
            return
        self._anim.stop()
        self._anim.setDuration(duration(MOTION.normal))
        self._anim.setStartValue(self._fx.opacity())
        self._anim.setEndValue(0.0)
        self._anim.finished.connect(self.deleteLater)
        self._anim.start()


class ToastManager(QObject):
    """Ana pencereye bağlı toast yoneticisi. Hata toast'ları otomatik kapanmaz."""

    MAX_VISIBLE = 4

    def __init__(self, host: QWidget) -> None:
        super().__init__(host)
        self._host = host
        self._toasts: list[Toast] = []
        host.installEventFilter(self)

    def show(self, title: str, message: str = "", status: Status = Status.INFO) -> Toast:
        toast = Toast(title, message, status, self._host)
        toast.destroyed.connect(lambda: self._forget(toast))
        self._toasts.append(toast)
        while len(self._toasts) > self.MAX_VISIBLE:
            self._toasts.pop(0).deleteLater()
        timeout = 0 if status is Status.DANGER else MOTION.toast_visible
        toast.adjustSize()
        toast.appear(timeout)
        self._relayout()
        return toast

    def _forget(self, toast: Toast) -> None:
        if toast in self._toasts:
            self._toasts.remove(toast)
        self._relayout()

    def _relayout(self) -> None:
        # Toast'lar icerigin uzerinde yuzen katmandir; tek gerekli mutlak konumlandirma budur.
        y = SPACING.lg
        for t in list(self._toasts):
            try:
                t.move(self._host.width() - t.width() - SPACING.lg, y)
                t.raise_()
                y += t.height() + SPACING.sm
            except RuntimeError:  # silinmis C++ nesnesi
                continue

    def eventFilter(self, obj: QObject, event: QEvent) -> bool:  # noqa: N802
        host = getattr(self, "_host", None)
        if host is not None and obj is host and event.type() == QEvent.Type.Resize:
            self._relayout()
        return False

    @property
    def visible_count(self) -> int:
        return len(self._toasts)


# ---- Bildirim merkezi -----------------------------------------------------------------

from dataclasses import dataclass, field  # noqa: E402
from datetime import datetime  # noqa: E402

from PySide6.QtCore import Signal  # noqa: E402


@dataclass(slots=True)
class Notification:
    title: str
    message: str
    status: Status
    time: datetime = field(default_factory=datetime.now)
    read: bool = False


class NotificationCenter(QObject):
    """Uygulama bildirimlerinin tek kaynagi: header'daki zil + toast'lar."""

    changed = Signal()
    #: Her yeni bildirimde (bildirim, toast gösterildi mi)
    posted = Signal(object, bool)
    MAX_ITEMS = 50

    def __init__(self, toasts: ToastManager | None = None, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._toasts = toasts
        self.items: list[Notification] = []

    def notify(self, title: str, message: str = "", status: Status = Status.INFO,
               toast: bool = True) -> Notification:
        n = Notification(title, message, status)
        self.items.insert(0, n)
        del self.items[self.MAX_ITEMS:]
        if toast and self._toasts is not None:
            self._toasts.show(title, message, status)
        self.changed.emit()
        self.posted.emit(n, toast)
        return n

    @property
    def unread(self) -> int:
        return sum(1 for n in self.items if not n.read)

    def mark_all_read(self) -> None:
        for n in self.items:
            n.read = True
        self.changed.emit()

    def clear(self) -> None:
        self.items.clear()
        self.changed.emit()
