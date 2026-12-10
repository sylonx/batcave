"""Kullanıcının verdiği logodan uygulama varliklarini uretir (tek seferlik).

    python scripts/make_logo_assets.py docs/design/logo/batcave-logo-source.png \\
        src/batcave/gui/resources/branding

* batcave-logo.png: yalnızca mor yarasa, seffaf zemin (arayüz içinde).
* batcave-icon.png: 512x512 kare, koyu zemin (pencere / gorev cubugu ikonu).
"""

from __future__ import annotations

import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import numpy as np  # noqa: E402
from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtGui import QGuiApplication, QImage  # noqa: E402

SMOOTH = Qt.TransformationMode.SmoothTransformation
KEEP = Qt.AspectRatioMode.KeepAspectRatio


def main(src: str, out: str) -> None:
    img = QImage(src).convertToFormat(QImage.Format.Format_RGBA8888)
    w, h = img.width(), img.height()
    raw = np.frombuffer(img.constBits(), dtype=np.uint8)
    a = raw.reshape(h, img.bytesPerLine() // 4, 4)[:, :w].astype(float)
    r, g, b = a[..., 0], a[..., 1], a[..., 2]
    score = b - g
    mask = score > 120
    pr, pg, pb = (np.median(c[mask]) for c in (r, g, b))
    alpha = np.clip((score - 25) / (np.median(score[mask]) - 25), 0, 1)
    ys, xs = np.where(alpha > 0.02)
    y0, y1, x0, x1 = ys.min(), ys.max() + 1, xs.min(), xs.max() + 1

    # Logo: seffaf zeminde yalnizca mor yarasa.
    crop = alpha[y0:y1, x0:x1]
    ch, cw = crop.shape
    pad = int(cw * 0.04)
    hh, ww = ch + 2 * pad, cw + 2 * pad
    outa = np.zeros((hh, ww, 4), dtype=np.uint8)
    outa[..., 0], outa[..., 1], outa[..., 2] = int(pr), int(pg), int(pb)
    outa[pad:pad + ch, pad:pad + cw, 3] = (crop * 255).round().astype(np.uint8)
    QImage(outa.tobytes(), ww, hh, ww * 4, QImage.Format.Format_RGBA8888).copy().save(
        f"{out}/batcave-logo.png"
    )

    # Uygulama ikonu: orijinal kompozisyondan kare kesit, 512px.
    cx, cy = (x0 + x1) // 2, (y0 + y1) // 2
    side = int((x1 - x0) * 1.22)
    sq = img.copy(cx - side // 2, cy - side // 2, side, side)
    sq.scaled(512, 512, KEEP, SMOOTH).convertToFormat(QImage.Format.Format_RGB888).save(
        f"{out}/batcave-icon.png"
    )
    print(f"logo {ww}x{hh}, ikon 512x512")


if __name__ == "__main__":
    _app = QGuiApplication([])
    main(sys.argv[1], sys.argv[2])
