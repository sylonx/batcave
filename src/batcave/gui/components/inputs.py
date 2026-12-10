"""Girdi bilesenleri: TextField, SearchBar, Dropdown, Checkbox, ToggleSwitch."""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtCore import (
    Property,
    QEasingCurve,
    QPropertyAnimation,
    QRectF,
    QSize,
    Qt,
    Signal,
)
from PySide6.QtGui import QColor, QPainter, QPaintEvent
from PySide6.QtWidgets import (
    QAbstractButton,
    QCheckBox,
    QComboBox,
    QLineEdit,
    QVBoxLayout,
    QWidget,
)

from batcave.gui.components.text import Text
from batcave.gui.icons import icon
from batcave.gui.motion import animations_enabled
from batcave.gui.themes import MOTION, PALETTE, SPACING, repolish


class TextField(QWidget):
    """Etiket + girdi + hata metni. ``set_error("...")`` hata durumunu gösterir."""

    def __init__(
        self,
        label: str,
        placeholder: str = "",
        helper: str = "",
        mono: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setProperty("surface", "transparent")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACING.xs)
        self.label = Text(label, "label")
        self.input = QLineEdit()
        self.input.setPlaceholderText(placeholder)
        if mono:
            self.input.setProperty("mono", True)
        self.label.setBuddy(self.input)
        self.helper = Text(helper, "caption", wrap=True)
        self.helper.setVisible(bool(helper))
        self._helper_text = helper
        layout.addWidget(self.label)
        layout.addWidget(self.input)
        layout.addWidget(self.helper)
        layout.addStretch(1)  # yan yana alanlarda girdiler ayni hizada kalsin

    def text(self) -> str:
        return self.input.text()

    def set_error(self, message: str | None) -> None:
        invalid = bool(message)
        self.input.setProperty("invalid", invalid)
        repolish(self.input)
        self.helper.setProperty("role", "error-text" if invalid else "caption")
        self.helper.setText(message or self._helper_text)
        self.helper.setVisible(bool(message or self._helper_text))
        repolish(self.helper)


class SearchBar(QLineEdit):
    """Arama ikonu + temizleme butonu olan arama kutusu."""

    def __init__(self, placeholder: str = "Ara...", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setPlaceholderText(placeholder)
        self.setClearButtonEnabled(True)
        self.addAction(icon("search"), QLineEdit.ActionPosition.LeadingPosition)
        self.setMinimumWidth(220)


class Dropdown(QComboBox):
    def __init__(self, items: Sequence[str] = (), parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.addItems(list(items))
        self.setCursor(Qt.CursorShape.PointingHandCursor)


class Checkbox(QCheckBox):
    def __init__(self, text: str, parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)


class ToggleSwitch(QAbstractButton):
    """Açık/kapalı anahtari. Renkler token'lardan; kısa (120 ms) kayma animasyonu."""

    toggled_value = Signal(bool)

    _W, _H = 36, 20

    def __init__(self, checked: bool = False, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setCheckable(True)
        self.setChecked(checked)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._pos = 1.0 if checked else 0.0
        self._anim = QPropertyAnimation(self, b"knob", self)
        self._anim.setDuration(MOTION.fast)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.toggled.connect(self._animate)

    def sizeHint(self) -> QSize:  # noqa: N802
        return QSize(self._W, self._H)

    def _get_knob(self) -> float:
        return self._pos

    def _set_knob(self, value: float) -> None:
        self._pos = value
        self.update()

    knob = Property(float, _get_knob, _set_knob)

    def _animate(self, checked: bool) -> None:
        self._anim.stop()
        if not animations_enabled():
            self._set_knob(1.0 if checked else 0.0)
            self.toggled_value.emit(checked)
            return
        self._anim.setStartValue(self._pos)
        self._anim.setEndValue(1.0 if checked else 0.0)
        self._anim.start()
        self.toggled_value.emit(checked)

    def paintEvent(self, event: QPaintEvent) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        enabled = self.isEnabled()
        on = QColor(PALETTE.primary)
        if not enabled:
            on.setAlphaF(0.35)
        off = QColor(PALETTE.bg_elevated)
        track = QColor(
            int(off.red() + (on.red() - off.red()) * self._pos),
            int(off.green() + (on.green() - off.green()) * self._pos),
            int(off.blue() + (on.blue() - off.blue()) * self._pos),
        )
        rect = QRectF(0.5, 0.5, self._W - 1, self._H - 1)
        p.setPen(QColor(PALETTE.primary_secondary if self.hasFocus() else PALETTE.border_strong))
        p.setBrush(track)
        p.drawRoundedRect(rect, self._H / 2, self._H / 2)
        d = self._H - 6
        x = 3 + (self._W - d - 6) * self._pos
        knob_color = PALETTE.text_primary if enabled else PALETTE.text_muted
        if self.underMouse() and enabled:
            knob_color = PALETTE.text_on_primary
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(knob_color))
        p.drawEllipse(QRectF(x, 3, d, d))
        p.end()
