"""Batcave Dark tema token'ları - renk, tipografi, olcu ve hareket için TEK kaynak.

Kural: Widget'lar renk/font/olcu degeri tanimlamaz. QSS (``styles.qss``)
bu token'lardan uretilir; QSS'in ulasamadigi yerler (QPainter ile cizilen
toggle, tablo hucresi rengi) ``qcolor()`` ile yine buradan okur.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import StrEnum


@dataclass(frozen=True, slots=True)
class Palette:
    # Yuzeyler (en koyudan en acige: derinlik hissi)
    bg_main: str = "#0B0D12"
    bg_sidebar: str = "#10131B"
    bg_card: str = "#151925"
    bg_elevated: str = "#1C2230"
    # Turetilmis yardimci tonlar (palet disi yeni renk degil, yuzeylerin ara tonlari)
    border: str = "#232A3A"
    border_strong: str = "#2E3648"
    overlay: str = "rgba(5, 6, 10, 0.72)"
    # Birincil
    primary: str = "#8B5CF6"
    primary_secondary: str = "#A78BFA"
    primary_hover: str = "#7C3AED"
    primary_subtle: str = "rgba(139, 92, 246, 0.14)"
    # Metin
    text_primary: str = "#F3F4F6"
    text_secondary: str = "#9CA3AF"
    # #6B7280 (spesifikasyon) kartlarda 3.6:1 kaliyordu; WCAG AA icin acildi (kullanici onayi).
    text_muted: str = "#818997"
    text_on_primary: str = "#FFFFFF"
    # Durum
    success: str = "#22C55E"
    warning: str = "#F59E0B"
    danger: str = "#EF4444"
    danger_hover: str = "#DC2626"
    # Beyaz yazili dolgu butonlari: AA (4.5:1) icin bir ton koyu (kullanici onayi).
    button_primary: str = "#7C3AED"
    button_primary_hover: str = "#6D28D9"
    button_danger: str = "#DC2626"
    button_danger_hover: str = "#B91C1C"
    info: str = "#38BDF8"
    success_subtle: str = "rgba(34, 197, 94, 0.12)"
    warning_subtle: str = "rgba(245, 158, 11, 0.12)"
    danger_subtle: str = "rgba(239, 68, 68, 0.12)"
    info_subtle: str = "rgba(56, 189, 248, 0.12)"


@dataclass(frozen=True, slots=True)
class Typography:
    """İlk yuklu font kullanılır. Boyutlar piksel."""

    family: str = '"Inter", "Segoe UI", "Noto Sans", "DejaVu Sans", sans-serif'
    families: tuple[str, ...] = ("Inter", "Segoe UI", "Noto Sans", "DejaVu Sans")
    mono_family: str = (
        '"JetBrains Mono", "Cascadia Mono", "Consolas", "Noto Sans Mono", '
        '"DejaVu Sans Mono", monospace'
    )
    mono_families: tuple[str, ...] = (
        "JetBrains Mono", "Cascadia Mono", "Consolas", "Noto Sans Mono", "DejaVu Sans Mono"
    )
    page_title: int = 22
    section_title: int = 16
    card_title: int = 11      # BUYUK HARF etiket
    metric: int = 24          # kartlardaki buyuk sayi
    body: int = 13
    secondary: int = 13
    label: int = 12
    table: int = 12
    mono: int = 12
    caption: int = 11
    regular: int = 400
    medium: int = 500
    semibold: int = 600
    bold: int = 700


@dataclass(frozen=True, slots=True)
class Spacing:
    """4 px tabanlı olcek."""

    xxs: int = 2
    xs: int = 4
    sm: int = 8
    md: int = 12
    lg: int = 16
    xl: int = 24
    xxl: int = 32


@dataclass(frozen=True, slots=True)
class Radius:
    sm: int = 4
    md: int = 6
    lg: int = 10
    pill: int = 999


@dataclass(frozen=True, slots=True)
class Sizes:
    control_height: int = 34     # buton, input, dropdown
    control_height_sm: int = 28
    icon: int = 16
    icon_lg: int = 20
    sidebar_width: int = 232
    sidebar_collapsed: int = 64
    header_height: int = 64
    window_min_w: int = 1000
    window_min_h: int = 650
    window_default_w: int = 1440
    window_default_h: int = 900


@dataclass(frozen=True, slots=True)
class Motion:
    """Kısa ve olculu animasyon sureleri (ms)."""

    fast: int = 120
    normal: int = 180
    toast_visible: int = 4000


class Status(StrEnum):
    NEUTRAL = ""
    SUCCESS = "success"
    WARNING = "warning"
    DANGER = "danger"
    INFO = "info"
    ACCENT = "accent"
    MUTED = "muted"


PALETTE = Palette()
TYPE = Typography()
SPACING = Spacing()
RADIUS = Radius()
SIZES = Sizes()
MOTION = Motion()

STATUS_COLOR: dict[Status, str] = {
    Status.NEUTRAL: PALETTE.text_primary,
    Status.SUCCESS: PALETTE.success,
    Status.WARNING: PALETTE.warning,
    Status.DANGER: PALETTE.danger,
    Status.INFO: PALETTE.info,
    Status.ACCENT: PALETTE.primary_secondary,
    Status.MUTED: PALETTE.text_muted,
}


def template_values() -> dict[str, str]:
    """``styles.qss`` icindeki ``$ad`` yer tutucularinin degerleri."""
    values: dict[str, str] = {}
    for prefix, group in (("", PALETTE), ("type_", TYPE), ("sp_", SPACING), ("r_", RADIUS),
                          ("size_", SIZES)):
        for key, val in asdict(group).items():
            if isinstance(val, tuple):
                continue
            values[f"{prefix}{key}"] = str(val)
    return values
