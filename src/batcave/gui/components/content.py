"""Ana içerik alani: sayfa yigini, ortak kenar boslugu, dikey kaydirma, kısa gecis."""

from __future__ import annotations

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, Qt
from PySide6.QtWidgets import (
    QFrame,
    QGraphicsOpacityEffect,
    QScrollArea,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from batcave.gui.motion import animations_enabled
from batcave.gui.themes import MOTION


class ContentArea(QStackedWidget):
    """Her sayfa bir QScrollArea içinde: kucuk pencerede içerik kesilmez, kayar.

    Gecis: yeni sayfa 120 ms'de belirir (opacity). Animasyon bitince efekt
    kaldirilir; tablolarin cizim performansi etkilenmez.
    """

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ContentArea")
        self.pages: list[QWidget] = []
        self._anim: QPropertyAnimation | None = None

    def add_page(self, page: QWidget) -> None:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(page)
        # Okunabilirlik icin genisligi sinirli sayfalar (Settings, About) ortalanir.
        scroll.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        self.pages.append(page)
        self.addWidget(scroll)

    def show_page(self, index: int, animate: bool = True) -> None:
        if index == self.currentIndex():
            return
        self.setCurrentIndex(index)
        if not animate or not animations_enabled():
            return
        target = self.currentWidget()
        if target is None:
            return
        fx = QGraphicsOpacityEffect(target)
        target.setGraphicsEffect(fx)
        anim = QPropertyAnimation(fx, b"opacity", self)
        anim.setDuration(MOTION.fast)
        anim.setStartValue(0.0)
        anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        anim.finished.connect(lambda: target.setGraphicsEffect(None))  # type: ignore[arg-type]
        anim.start()
        self._anim = anim

    def page_at(self, index: int) -> QWidget:
        return self.pages[index]


def page_layout(widget: QWidget) -> QVBoxLayout:
    """Tüm sayfalarin ortak ic duzeni (kenar boslugu tokenlardan)."""
    from batcave.gui.themes import SPACING

    layout = QVBoxLayout(widget)
    layout.setContentsMargins(SPACING.xxl, SPACING.xl, SPACING.xxl, SPACING.xl)
    layout.setSpacing(SPACING.lg)
    return layout
