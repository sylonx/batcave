"""Arayüz metinleri Türkçe karakterlerle yazılır; harf dönüşümü ve arama Türkçe kurala uyar."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from batcave.gui.text import search_key, sort_key, tr_lower, tr_upper

GUI = Path(__file__).resolve().parents[1] / "src" / "batcave" / "gui"

# Türkçe karaktersiz (ASCII) yazılmış sık kelimeler: arayüz metninde görünmemeli.
ASCII_TURKISH = {
    "icin", "baglanti", "baglantilar", "kurali", "kurallari", "adi", "yukleniyor", "tum",
    "tumu", "guvenlik", "ag", "trafigi", "olaylari", "gorunum", "ayrintilar",
    "degisiklik", "yalnizca", "secili", "duzenle", "goruntule", "vazgec",
    "kaldir", "basarili", "basarisiz", "uyari", "surec", "kapali", "acik", "bugun", "once",
    "yon", "diger", "gecersiz", "varsayilan", "kullanici", "islem", "erisim", "surum",
}


def _ui_strings() -> list[tuple[str, str]]:
    out = []
    for path in GUI.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docs = {
            id(n.body[0].value) for n in ast.walk(tree)
            if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef))
            and n.body and isinstance(n.body[0], ast.Expr)
            and isinstance(n.body[0].value, ast.Constant)
        }
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs:
                out.append((path.name, n.value))
    return out


def test_ui_strings_use_turkish_letters() -> None:
    offenders = [
        (name, text) for name, text in _ui_strings()
        if any(w.lower() in ASCII_TURKISH and not w.isupper()
               for w in re.findall(r"(?<![\w'])[A-Za-z]+(?![\w])", text))
    ]
    assert offenders == []


def test_turkish_case_mapping() -> None:
    assert tr_upper("ağ trafiği") == "AĞ TRAFİĞİ"
    assert tr_upper("bağlantı") == "BAĞLANTI"
    assert tr_upper("Firewall kuralları") == "FIREWALL KURALLARI"
    assert tr_upper("Aktif bağlantı (IPv4)") == "AKTİF BAĞLANTI (IPV4)"
    assert tr_lower("İZİN VERİLEN") == "izin verilen"
    assert tr_lower("KAPALI") == "kapalı"


def test_search_ignores_case_and_turkish_letters() -> None:
    hay = search_key("İzin verilen: Güvenlik duvarı")
    for needle in ("izin", "İZİN", "Izin", "guvenlik", "güvenlik", "duvari", "DUVARI"):
        assert search_key(needle) in hay


def test_sort_follows_turkish_alphabet() -> None:
    words = ["Zil", "çay", "Cam", "ılık", "İnce", "Hız", "Şube", "Su", "Ördek", "Oda", "Üye", "Uç"]
    assert sorted(words, key=sort_key) == [
        "Cam", "çay", "Hız", "ılık", "İnce", "Oda", "Ördek", "Su", "Şube", "Uç", "Üye", "Zil",
    ]
