"""Arayüz animasyonlarının açık/kapalı durumu (Ayarlar > Görünüm > Animasyonlar).

Kapalıyken geçişler anında olur; bileşenler animasyon başlatmadan önce buna bakar.
"""

from __future__ import annotations

_enabled = True


def animations_enabled() -> bool:
    return _enabled


def set_animations_enabled(enabled: bool) -> None:
    global _enabled
    _enabled = bool(enabled)


def duration(ms: int) -> int:
    """Animasyonlar kapalıysa 0 (anında), açıksa verilen süre."""
    return ms if _enabled else 0
