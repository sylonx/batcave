"""Tema sistemi: token'lar (``dark_theme``) + QSS sablonu (``styles.qss``)."""

from __future__ import annotations

from importlib import resources
from string import Template

from PySide6.QtGui import QColor
from PySide6.QtWidgets import QApplication, QWidget

from batcave.gui.themes.dark_theme import (
    MOTION,
    PALETTE,
    RADIUS,
    SIZES,
    SPACING,
    STATUS_COLOR,
    TYPE,
    Status,
    template_values,
)

__all__ = [
    "MOTION", "PALETTE", "RADIUS", "SIZES", "SPACING", "TYPE", "Status",
    "apply_theme", "configure_qt", "load_stylesheet", "qcolor", "repolish", "set_status",
]


def load_stylesheet() -> str:
    """QSS sablonunu token'larla doldurur. Eksik token varsa hata verir (sessizce gecmez)."""
    raw = resources.files("batcave.gui.themes").joinpath("styles.qss").read_text("utf-8")
    return Template(raw).substitute(template_values())


def configure_qt() -> None:
    """QApplication OLUSTURULMADAN önce cagrilir: HiDPI davranisini iki platformda esitler."""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QGuiApplication

    QGuiApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )


def apply_theme(app: QApplication) -> None:
    """Windows ve Linux'ta aynı görünüm: yerel stil yerine Fusion + ortak QSS + font sırası."""
    from batcave.gui.themes.fonts import ui_font

    app.setStyle("Fusion")
    app.setFont(ui_font())
    app.setStyleSheet(load_stylesheet())


def qcolor(status: Status) -> QColor:
    """QSS'in ulasamadigi yerler (tablo hucresi, QPainter) için durum rengi."""
    return QColor(STATUS_COLOR[status])


def repolish(widget: QWidget) -> None:
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)


def set_status(widget: QWidget, status: Status) -> None:
    widget.setProperty("status", status.value)
    repolish(widget)
