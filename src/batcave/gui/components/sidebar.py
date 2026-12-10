"""Sol navigasyon: logo, ikonlu menü, mor aktif vurgu, animasyonlu daraltma.

Genislik: 232 px (açık) / 64 px (dar). Dar modda yalnızca ikonlar görünür ve
her ogenin adı tooltip ile okunur. Klavye: Ctrl+B daraltir/acar (MainWindow).
"""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtCore import QEasingCurve, QSize, Qt, QVariantAnimation, Signal
from PySide6.QtGui import QPainter, QPaintEvent
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from batcave import __app_name__
from batcave.gui.branding import logo_pixmap
from batcave.gui.components.text import Text
from batcave.gui.icons import icon
from batcave.gui.motion import animations_enabled
from batcave.gui.navigation import NAV_ITEMS, NavItem
from batcave.gui.themes import MOTION, SIZES, SPACING
from batcave.i18n import tr

LOGO_SIZE = 28


class LogoMark(QWidget):
    """Batcave logosu (kullanıcının verdiği yarasa). Zeminsiz; kanat genisligi widget'i doldurur."""

    def __init__(self, size: int = LOGO_SIZE, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        width = int(size * 1.35)
        self.setFixedSize(width, size)
        self._logo = logo_pixmap(width)
        self.setAccessibleName(tr("Batcave logosu"))

    def paintEvent(self, event: QPaintEvent) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        ratio = self._logo.devicePixelRatio()
        lh = self._logo.height() / ratio
        p.drawPixmap(0, int(round((self.height() - lh) / 2)), self._logo)
        p.end()


class NavButton(QPushButton):
    def __init__(self, item: NavItem, parent: QWidget | None = None) -> None:
        super().__init__(item.title, parent)
        self.item = item
        self.setProperty("variant", "nav")
        self.setCheckable(True)
        self.setIcon(icon(item.icon, size=SIZES.icon_lg))
        self.setIconSize(QSize(SIZES.icon_lg, SIZES.icon_lg))
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        # Fare tiklamasi odak almaz; odak cercevesi yalnizca klavye (Tab) ile gorunur.
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setToolTip(item.title)
        self.setAccessibleName(item.title)

    def set_collapsed(self, collapsed: bool) -> None:
        self.setText("" if collapsed else self.item.title)
        self.setProperty("collapsed", collapsed)
        self.style().unpolish(self)
        self.style().polish(self)


class Sidebar(QFrame):
    page_selected = Signal(int)
    collapsed_changed = Signal(bool)

    def __init__(self, items: Sequence[NavItem] = NAV_ITEMS,
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Sidebar")
        self.collapsed = False
        self.setFixedWidth(SIZES.sidebar_width)

        root = QVBoxLayout(self)
        root.setContentsMargins(SPACING.md, SPACING.lg, SPACING.md, SPACING.md)
        root.setSpacing(SPACING.xxs)

        # Logo + ad
        brand = QHBoxLayout()
        brand.setContentsMargins(SPACING.xxs, 0, 0, 0)
        brand.setSpacing(SPACING.sm + 2)
        brand.addWidget(LogoMark())
        names = QVBoxLayout()
        names.setSpacing(0)
        self.app_name = Text(__app_name__, "section-title")
        self.app_name.setObjectName("SidebarAppName")
        self.app_sub = Text(tr("Firewall"), "caption")
        names.addWidget(self.app_name)
        names.addWidget(self.app_sub)
        brand.addLayout(names, 1)
        root.addLayout(brand)
        root.addSpacing(SPACING.xl)

        self.section_label = Text(tr("MENÜ"), "card-title")
        self.section_label.setContentsMargins(SPACING.sm, 0, 0, SPACING.xs)
        root.addWidget(self.section_label)

        self.group = QButtonGroup(self)
        self.group.setExclusive(True)
        self.buttons: list[NavButton] = []
        bottom: list[NavButton] = []
        for i, item in enumerate(items):
            btn = NavButton(item)
            self.group.addButton(btn, i)
            self.buttons.append(btn)
            if item.pinned_bottom:
                bottom.append(btn)
            else:
                root.addWidget(btn)
        self.group.idClicked.connect(self.page_selected.emit)

        root.addStretch(1)
        divider = QFrame()
        divider.setObjectName("SidebarDivider")
        divider.setFixedHeight(1)
        root.addWidget(divider)
        root.addSpacing(SPACING.sm)
        for btn in bottom:
            root.addWidget(btn)

        self.toggle_button = QPushButton()
        self.toggle_button.setProperty("variant", "nav")
        self.toggle_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_button.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.toggle_button.setIconSize(QSize(SIZES.icon_lg, SIZES.icon_lg))
        self.toggle_button.clicked.connect(lambda: self.set_collapsed(not self.collapsed))
        root.addWidget(self.toggle_button)
        self._update_toggle()

        self._anim = QVariantAnimation(self)
        self._anim.setDuration(MOTION.normal)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(lambda w: self.setFixedWidth(int(w)))

    def select(self, index: int) -> None:
        self.buttons[index].setChecked(True)
        self.page_selected.emit(index)

    def current_index(self) -> int:
        return self.group.checkedId()

    def set_collapsed(self, collapsed: bool, animate: bool = True) -> None:
        if collapsed == self.collapsed:
            return
        self.collapsed = collapsed
        for btn in self.buttons:
            btn.set_collapsed(collapsed)
        for w in (self.app_name, self.app_sub, self.section_label):
            w.setVisible(not collapsed)
        self._update_toggle()
        target = SIZES.sidebar_collapsed if collapsed else SIZES.sidebar_width
        if animate and animations_enabled():
            self._anim.stop()
            self._anim.setStartValue(self.width())
            self._anim.setEndValue(target)
            self._anim.start()
        else:
            self.setFixedWidth(target)
        self.collapsed_changed.emit(collapsed)

    def _update_toggle(self) -> None:
        name = "panel-left-open" if self.collapsed else "panel-left-close"
        label = tr("Menüyü genişlet") if self.collapsed else tr("Menüyü daralt")
        self.toggle_button.setIcon(icon(name, size=SIZES.icon_lg))
        self.toggle_button.setText("" if self.collapsed else label)
        self.toggle_button.setToolTip(f"{label} (Ctrl+B)")
        self.toggle_button.setAccessibleName(label)
        self.toggle_button.setProperty("collapsed", self.collapsed)
        self.toggle_button.style().unpolish(self.toggle_button)
        self.toggle_button.style().polish(self.toggle_button)
