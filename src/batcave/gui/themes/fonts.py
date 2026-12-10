"""Font seçimi: token'lardaki siradan ilk yuklu font."""

from __future__ import annotations

from PySide6.QtGui import QFont, QFontDatabase

from batcave.gui.themes.dark_theme import TYPE


def _first_available(candidates: tuple[str, ...]) -> str | None:
    installed = set(QFontDatabase.families())
    return next((f for f in candidates if f in installed), None)


def ui_font() -> QFont:
    font = QFont()
    family = _first_available(TYPE.families)
    if family:
        font.setFamily(family)
    font.setPixelSize(TYPE.body)
    return font


def mono_font() -> QFont:
    family = _first_available(TYPE.mono_families)
    font = QFont(family) if family else QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    font.setPixelSize(TYPE.mono)
    return font
