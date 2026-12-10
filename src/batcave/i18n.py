"""Arayüz dili (Türkçe kaynak, İngilizce çeviri).

Kaynak metinler Türkçedir ve ``tr("...")`` ile yazılır. İngilizce seçiliyse metin
``locale/en.json`` kataloğunda aranır; bulunamazsa Türkçe metin gösterilir.
Değişkenli metinler ``tr("{n} kural", n=5)`` biçimindedir (``str.format``).

Dil süreç başında bir kez belirlenir (ayar değişikliği yeniden başlatınca uygulanır):
``BATCAVE_LANG`` ortam değişkeni, yoksa kullanıcının ayar dosyasındaki ``language``.
Bu modül başka Batcave modülü içe aktarmaz (döngüsel içe aktarma olmasın diye).
"""

from __future__ import annotations

import json
import os
import sys
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any

SOURCE_LANGUAGE = "tr"
LANGUAGES = ("tr", "en")

_current: str | None = None


def _settings_file() -> Path:
    home = Path.home()
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming") / "Batcave"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config") / "batcave"
    return base / "settings.json"


def _detect() -> str:
    env = os.environ.get("BATCAVE_LANG", "")
    if env in LANGUAGES:
        return env
    try:
        data = json.loads(_settings_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return SOURCE_LANGUAGE
    lang = data.get("language") if isinstance(data, dict) else None
    return lang if lang in LANGUAGES else SOURCE_LANGUAGE


def current_language() -> str:
    global _current
    if _current is None:
        _current = _detect()
    return _current


def set_language(code: str) -> None:
    """Süreç dilini değiştirir. Yalnızca başlangıçta (yardımcı süreç, testler) kullanılır:
    modül düzeyinde çevrilmiş metinler içe aktarıldıkları andaki dilde kalır."""
    global _current
    if code not in LANGUAGES:
        raise ValueError(f"Desteklenmeyen dil: {code!r}")
    _current = code


@cache
def catalog(code: str) -> dict[str, str]:
    if code == SOURCE_LANGUAGE:
        return {}
    raw = resources.files("batcave.locale").joinpath(f"{code}.json").read_text("utf-8")
    data: dict[str, str] = json.loads(raw)
    return data


def tr(text: str, /, **values: Any) -> str:
    """Metni geçerli dile çevirir; ``values`` varsa ``str.format`` ile doldurur."""
    lang = current_language()
    out = catalog(lang).get(text, text) if lang != SOURCE_LANGUAGE else text
    return out.format(**values) if values else out


CONTEXT_SEP = "\u0004"


def trc(context: str, text: str, /, **values: Any) -> str:
    """Aynı Türkçe metnin farklı anlamları için bağlamlı çeviri (katalog anahtarı
    ``bağlam\\x04metin``). Türkçede bağlam yok sayılır."""
    lang = current_language()
    out = text
    if lang != SOURCE_LANGUAGE:
        out = catalog(lang).get(f"{context}{CONTEXT_SEP}{text}", text)
    return out.format(**values) if values else out
