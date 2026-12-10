"""Sayi/boyut/zaman bicimlendirme (arayüz genelinde tutarli)."""

from __future__ import annotations

from datetime import datetime

from batcave.i18n import tr

_UNITS = ("B", "KB", "MB", "GB", "TB")


def format_bytes(n: float, precision: int = 1) -> str:
    value = float(n)
    for unit in _UNITS:
        if abs(value) < 1024 or unit == _UNITS[-1]:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.{precision}f} {unit}"
        value /= 1024
    raise AssertionError("unreachable")


def format_rate(bytes_per_s: float) -> str:
    return f"{format_bytes(bytes_per_s)}/s"


def format_count(n: int | None) -> str:
    """1234 -> '1.234' (Türkçe binlik ayraci); None -> '-'."""
    if n is None:
        return "-"
    return f"{n:,}".replace(",", ".")


def format_relative(t: datetime, now: datetime | None = None) -> str:
    now = now or datetime.now()
    secs = int((now - t).total_seconds())
    if secs < 60:
        return tr("az önce")
    if secs < 3600:
        return tr("{v0} dk önce", v0=secs // 60)
    if secs < 86400:
        return tr("{v0} sa önce", v0=secs // 3600)
    return t.strftime("%d.%m %H:%M")
