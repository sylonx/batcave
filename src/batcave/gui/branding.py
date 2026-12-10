"""Batcave marka varliklari: logo (seffaf zeminli yarasa) ve uygulama ikonu.

Kaynak gorsel kullanıcı tarafından verildi (``docs/design/logo/``); arayüz
varliklari ``scripts/make_logo_assets.py`` ile uretildi.
"""

from __future__ import annotations

from functools import lru_cache
from importlib import resources

from PySide6.QtCore import QByteArray, Qt
from PySide6.QtGui import QIcon, QImage, QPixmap

from batcave.i18n import tr

_PKG = "batcave.gui.resources.branding"


@lru_cache(maxsize=4)
def _image(name: str) -> QImage:
    data = resources.files(_PKG).joinpath(name).read_bytes()
    img = QImage()
    if not img.loadFromData(QByteArray(data), "PNG"):
        raise RuntimeError(tr("Logo yüklenemedi: {name}", name=name))
    return img


def logo_image() -> QImage:
    """Yalnızca yarasa (mor), seffaf zemin. En/boy orani yaklasik 2:1."""
    return _image("batcave-logo.png")


def logo_pixmap(width: int, ratio: float = 2.0) -> QPixmap:
    px = QPixmap.fromImage(logo_image().scaledToWidth(
        int(width * ratio), Qt.TransformationMode.SmoothTransformation))
    px.setDevicePixelRatio(ratio)
    return px


def app_icon() -> QIcon:
    """Pencere / gorev cubugu ikonu (koyu zemin üzerinde logo)."""
    icon = QIcon()
    base = _image("batcave-icon.png")
    for size in (16, 24, 32, 48, 64, 128, 256, 512):
        icon.addPixmap(QPixmap.fromImage(base.scaled(
            size, size, Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.SmoothTransformation)))
    return icon
