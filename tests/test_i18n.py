"""İngilizce dil desteği: katalog eksiksizliği, dil seçimi, yardımcı süreç dili."""

from __future__ import annotations

import ast
import json
import os
import string
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

from batcave import i18n
from batcave.i18n import CONTEXT_SEP, catalog, set_language, tr, trc

SRC = Path(__file__).resolve().parents[1] / "src" / "batcave"


def _source_keys() -> dict[str, str]:
    """Kaynak koddaki tüm tr("...") / trc("bağlam", "...") metinleri -> dosya:satır."""
    keys: dict[str, str] = {}
    for path in sorted(SRC.rglob("*.py")):
        for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)):
                continue
            where = f"{path.relative_to(SRC)}:{n.lineno}"
            if n.func.id == "tr":
                arg = n.args[0]
                assert isinstance(arg, ast.Constant) and isinstance(arg.value, str), (
                    f"{where}: tr() ilk argümanı sabit metin olmalı")
                keys.setdefault(arg.value, where)
            elif n.func.id == "trc":
                ctx, arg = n.args[0], n.args[1]
                assert isinstance(ctx, ast.Constant) and isinstance(arg, ast.Constant), where
                keys.setdefault(f"{ctx.value}{CONTEXT_SEP}{arg.value}", where)
    return keys


def _fields(text: str) -> list[tuple[str, str | None, str]]:
    return sorted((name, conv or "", spec or "")
                  for _, name, spec, conv in string.Formatter().parse(text) if name is not None)


@pytest.fixture
def lang() -> Any:
    before = i18n.current_language()
    yield set_language
    set_language(before)


def test_english_catalog_is_complete() -> None:
    keys = _source_keys()
    en = catalog("en")
    missing = [f"{where}: {k!r}" for k, where in keys.items() if k not in en]
    assert not missing, "Çevirisi olmayan metinler:\n" + "\n".join(missing)
    unused = [k for k in en if k not in keys]
    assert not unused, f"Kaynakta olmayan katalog girdileri: {unused}"


def test_english_catalog_keeps_placeholders_and_spacing() -> None:
    for src, dst in catalog("en").items():
        assert dst.strip(), src
        assert _fields(src) == _fields(dst), (src, dst)
        assert src[:1].isspace() == dst[:1].isspace(), (src, dst)
        assert src[-1:].isspace() == dst[-1:].isspace(), (src, dst)


def test_english_catalog_has_no_turkish_letters() -> None:
    allowed = {"Türkçe"}
    bad = [v for v in catalog("en").values()
           if any(c in v for c in "çğıöşüÇĞİÖŞÜ") and v not in allowed]
    assert not bad


def test_tr_translates_and_formats(lang: Any) -> None:
    lang("tr")
    assert tr("Kural silindi") == "Kural silindi"
    assert tr("Kural eklendi: {name}", name="SSH") == "Kural eklendi: SSH"
    lang("en")
    assert tr("Kural silindi") == "Rule deleted"
    assert tr("Kural eklendi: {name}", name="SSH") == "Rule added: SSH"
    assert tr("Katalogda olmayan metin") == "Katalogda olmayan metin"   # Türkçe yedek


def test_context_distinguishes_same_turkish_text(lang: Any) -> None:
    lang("en")
    assert tr("Kurulu") == "Installed"
    assert trc("bağlantı", "Kurulu") == "Established"
    lang("tr")
    assert trc("bağlantı", "Kurulu") == "Kurulu"


def test_unsupported_language_is_rejected() -> None:
    with pytest.raises(ValueError):
        set_language("de")


def test_language_detection(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    monkeypatch.setattr(i18n, "_settings_file", lambda: settings)
    monkeypatch.delenv("BATCAVE_LANG", raising=False)
    assert i18n._detect() == "tr"                       # ayar dosyası yok
    settings.write_text('{"language": "en"}', encoding="utf-8")
    assert i18n._detect() == "en"
    settings.write_text('{"language": "xx"}', encoding="utf-8")
    assert i18n._detect() == "tr"                       # geçersiz değer: kaynak dil
    settings.write_text("bozuk", encoding="utf-8")
    assert i18n._detect() == "tr"
    monkeypatch.setenv("BATCAVE_LANG", "en")
    assert i18n._detect() == "en"                       # ortam değişkeni önce gelir


def test_settings_file_matches_app_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from batcave.core.paths import default_paths
    from batcave.core.platform_info import OSFamily

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    family = OSFamily.WINDOWS if sys.platform == "win32" else OSFamily.LINUX
    assert i18n._settings_file() == default_paths(family, dict(os.environ)).settings_file


def test_settings_accept_only_supported_languages() -> None:
    from batcave.services.settings_manager import Settings

    Settings(language="en").validate()
    with pytest.raises(ValueError):
        Settings(language="de").validate()


def test_language_setting_is_editable_and_saved(tmp_path: Path) -> None:
    from batcave.gui.data.settings import SETTINGS, ManagerSettingsProvider
    from batcave.services.settings_manager import SettingsManager

    d = next(s for s in SETTINGS if s.key == "language")
    assert d.editable and [c[0] for c in d.choices] == ["tr", "en"]
    mgr = SettingsManager(tmp_path / "settings.json")
    ManagerSettingsProvider(mgr).save({"language": "en"})
    assert json.loads((tmp_path / "settings.json").read_text(encoding="utf-8"))["language"] == "en"


def test_helper_answers_in_requested_language(lang: Any) -> None:
    from batcave import helper

    lang("tr")
    req = {"version": helper.PROTOCOL_VERSION, "operation": "yok", "params": {}, "lang": "en"}
    resp = helper.handle_request(json.dumps(req))
    assert resp["ok"] is False and "operation not allowed" in resp["error"]
    req["lang"] = "xx"
    assert helper.handle_request(json.dumps(req)) == {"ok": False, "error": "unsupported language"}


def test_helper_without_lang_keeps_current_language(lang: Any) -> None:
    from batcave import helper

    lang("en")
    req = {"version": helper.PROTOCOL_VERSION, "operation": "yok", "params": {}}
    assert "operation not allowed" in helper.handle_request(json.dumps(req))["error"]
    assert i18n.current_language() == "en"


def test_elevation_request_carries_language(lang: Any) -> None:
    from batcave.services.elevation import build_request

    lang("en")
    assert json.loads(build_request("ping"))["lang"] == "en"
    lang("tr")
    assert json.loads(build_request("ping"))["lang"] == "tr"


@pytest.mark.gui
@pytest.mark.parametrize("platform", ["linux", "windows"])
def test_english_window_shows_no_turkish_text(platform: str) -> None:
    """Yeni bir süreçte (modül düzeyindeki metinler de çevrilsin) tüm sayfalar İngilizce."""
    script = textwrap.dedent(f"""
        import sys
        from PySide6.QtWidgets import (QAbstractButton, QApplication, QComboBox, QLabel,
                                       QLineEdit, QTableWidget)
        app = QApplication([])
        from batcave.gui.demo import demo_manager
        from batcave.gui.main_window import MainWindow
        from batcave.gui.navigation import NAV_ITEMS
        w = MainWindow(demo_manager({platform!r}))
        w.resize(1440, 900)
        w.show()
        texts = []
        for i in range(len(NAV_ITEMS)):
            w.sidebar.select(i)
            app.processEvents()
        for wd in w.findChildren(QLabel):
            texts.append(wd.text())
        for wd in w.findChildren(QAbstractButton):
            texts += [wd.text(), wd.toolTip()]
        for wd in w.findChildren(QLineEdit):
            texts.append(wd.placeholderText())
        for wd in w.findChildren(QComboBox):
            texts += [wd.itemText(j) for j in range(wd.count())]
        for wd in w.findChildren(QTableWidget):
            texts += [wd.horizontalHeaderItem(j).text() for j in range(wd.columnCount())
                      if wd.horizontalHeaderItem(j)]
        print("\\n".join(t for t in texts if t))
    """)
    env = {**os.environ, "BATCAVE_LANG": "en", "QT_QPA_PLATFORM": "offscreen",
           "PYTHONIOENCODING": "utf-8",
           "PYTHONPATH": os.pathsep.join([str(SRC.parent), os.environ.get("PYTHONPATH", "")])}
    out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True,
                         encoding="utf-8", env=env, timeout=120, check=False)
    assert out.returncode == 0, out.stderr
    allowed = ("Türkçe", "Özer Işıkhan")
    lines = [ln for ln in out.stdout.splitlines() if ln.strip()]
    assert "Overview" in lines and "Firewall Rules" in lines
    turkish = [ln for ln in lines if any(c in ln for c in "çğıöşüÇĞİÖŞÜ")
               and not any(a in ln for a in allowed)]
    assert not turkish, turkish


def test_case_conversion_follows_language(lang: Any) -> None:
    from batcave.core.text import tr_lower, tr_upper

    lang("tr")
    assert tr_upper("izin") == "İZİN"
    assert tr_lower("IŞIK") == "ışık"
    lang("en")
    assert tr_upper("active connections") == "ACTIVE CONNECTIONS"
    assert tr_lower("INBOUND") == "inbound"
