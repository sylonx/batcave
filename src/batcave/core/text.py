"""Türkçe metin yardımcıları: büyük/küçük harf, arama ve sıralama.

Python'un ``str.upper()``/``lower()`` işlevleri Türkçe ``i/İ`` ve ``ı/I`` harflerini doğru
çevirmez ("bağlantı".upper() -> "BAĞLANTI" doğru ama "trafiği".upper() -> "TRAFIĞI" yanlış;
"İzin".lower() -> "i̇zin" fazladan nokta içerir). Arayüzdeki tüm dönüşümler buradan geçer.
"""

from __future__ import annotations

import re

from batcave.i18n import SOURCE_LANGUAGE, current_language

_FOLD = str.maketrans("çğıöşüâîû", "cgiosuaiu")
# Türk alfabesi sırası: c < ç, g < ğ, h < ı < i, o < ö, s < ş, u < ü
_COLLATE = str.maketrans({"ç": "c~", "ğ": "g~", "ı": "h~", "ö": "o~", "ş": "s~", "ü": "u~"})


# Arayüzde geçen Türkçe olmayan terimler: büyük harfte noktasız "I" ile yazılır (FIREWALL).
LATIN_TERMS = frozenset({
    "firewall", "windows", "linux", "nftables", "batcave", "ip", "ipv4", "ipv6", "pid", "api",
    "wifi", "wi", "fi", "mib", "cli", "gui", "ui", "id",
})
_WORD = re.compile(r"\w+")


def _upper_word(m: re.Match[str]) -> str:
    w = m.group()
    if w.lower() in LATIN_TERMS:
        return w.upper()
    return w.replace("i", "İ").replace("ı", "I").upper()


def tr_upper(text: str) -> str:
    """Arayüz dilinin kuralıyla büyük harf (İngilizcede ``str.upper``)."""
    if current_language() != SOURCE_LANGUAGE:
        return text.upper()
    return _WORD.sub(_upper_word, text)


def tr_lower(text: str) -> str:
    """Arayüz dilinin kuralıyla küçük harf (İngilizcede ``str.lower``)."""
    if current_language() != SOURCE_LANGUAGE:
        return text.lower()
    return text.replace("I", "ı").replace("İ", "i").lower()


def search_key(text: str) -> str:
    """Arama için normalleştirme: harf duyarsız ve Türkçe karakter duyarsız.

    "izin", "İZİN" ve "İzin" aynı sonucu verir; "guvenlik" yazan da "Güvenlik"i bulur
    (Türkçe klavyesi olmayan kullanıcılar için).
    """
    return text.replace("I", "i").replace("İ", "i").lower().translate(_FOLD)


def sort_key(text: str) -> str:
    """Türk alfabesi sırasına uygun, harf duyarsız sıralama anahtarı."""
    return tr_lower(text).translate(_COLLATE)
