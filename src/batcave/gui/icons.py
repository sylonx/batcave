"""İkon sistemi: Lucide (ISC lisansi) SVG ikonları, tema rengine boyanir.

Kullanim: ``icon("shield-check")`` veya ``icon("trash-2", Status.DANGER)``.
Yalnızca ``resources/icons`` altindaki ikonlar kullanılır; yeni ikon eklemek
için lucide-static paketinden SVG kopyalanir.
"""

from __future__ import annotations

from functools import lru_cache
from importlib import resources

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

from batcave.gui.themes import PALETTE, SIZES, Status
from batcave.gui.themes.dark_theme import STATUS_COLOR

_ICON_PKG = "batcave.gui.resources.icons"


def available_icons() -> list[str]:
    return sorted(
        p.name.removesuffix(".svg")
        for p in resources.files(_ICON_PKG).iterdir()
        if p.name.endswith(".svg")
    )


@lru_cache(maxsize=256)
def _svg(name: str, color: str) -> bytes:
    raw = resources.files(_ICON_PKG).joinpath(f"{name}.svg").read_text("utf-8")
    return raw.replace("currentColor", color).encode("utf-8")


def pixmap(name: str, color: str, size: int = SIZES.icon, ratio: float = 2.0) -> QPixmap:
    renderer = QSvgRenderer(QByteArray(_svg(name, color)))
    px = QPixmap(int(size * ratio), int(size * ratio))
    px.fill(Qt.GlobalColor.transparent)
    painter = QPainter(px)
    renderer.render(painter, QRectF(0, 0, px.width(), px.height()))
    painter.end()
    px.setDevicePixelRatio(ratio)
    return px


def icon(name: str, status: Status | None = None, size: int = SIZES.icon) -> QIcon:
    """Normal/disabled/active durumları olan QIcon olusturur.

    Sonuc onbellekte tutulur: büyük tablolarda her satır için SVG yeniden cizilmez
    (10.000 satirlik olay listesinde ~12 sn -> milisaniyeler; Design Phase 6).
    """
    return QIcon(_icon(name, status, size))


@lru_cache(maxsize=512)
def _icon(name: str, status: Status | None, size: int) -> QIcon:
    base = STATUS_COLOR[status] if status else PALETTE.text_secondary
    ic = QIcon()
    ic.addPixmap(pixmap(name, base, size), QIcon.Mode.Normal)
    ic.addPixmap(pixmap(name, PALETTE.text_primary, size), QIcon.Mode.Active)
    ic.addPixmap(pixmap(name, PALETTE.primary_secondary, size), QIcon.Mode.Selected)
    ic.addPixmap(pixmap(name, PALETTE.text_muted, size), QIcon.Mode.Disabled)
    # Secili (checked) butonlar: mor vurgu
    for mode in (QIcon.Mode.Normal, QIcon.Mode.Active):
        ic.addPixmap(pixmap(name, PALETTE.primary_secondary, size), mode, QIcon.State.On)
    return ic
