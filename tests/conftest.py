"""Ortak test ayarlari. Testler gerçek firewall'a veya pkexec/UAC'ye dokunmaz."""

from __future__ import annotations

import os

# GUI testleri ekransiz ortamda (CI, SSH) calisabilsin
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
# Testler varsayılan olarak kaynak dil (Türkçe) ile çalışır; kullanıcının dil ayarı testleri
# etkilemez. BATCAVE_TEST_LANG=en ile arayüz testleri İngilizce de koşturulabilir (CI).
os.environ["BATCAVE_LANG"] = os.environ.get("BATCAVE_TEST_LANG", "tr")

from typing import Any

import pytest


@pytest.fixture(autouse=True)
def _no_real_system_backup(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Yardımcı süreç işlemleri test edilirken gerçek /var/lib veya netsh'e yedek yazılmaz.
    Yedeğin kendisi tests/test_security_phase8.py'de geçici klasörle test edilir."""
    from batcave import helper

    calls: list[str] = []

    def fake(*args: Any) -> dict[str, Any]:
        calls.append(str(args[-1]))
        return {"backup": f"/test/backup-{len(calls)}"}

    monkeypatch.setattr(helper, "_linux_backup", fake)
    monkeypatch.setattr(helper, "_windows_backup", fake)
    return calls


# ---- test kategorileri (Phase 9) -------------------------------------------------------
# Windows ve Linux testleri ayrı çalıştırılabilir:  pytest -m linux  /  pytest -m windows
# Platform kodu her iki işletim sisteminde de sahte nesnelerle (mock) test edilir; gerçek
# sistem yalnızca 'integration' (izole nft namespace) ve 'windows_real' (salt-okunur)
# testlerinde, açıkça istenirse kullanılır.
_LINUX_MODULES = {"test_nft.py", "test_nft_netns.py"}
_WINDOWS_MODULES = {"test_windows_com.py", "test_windows_readonly.py",
                    "test_windows_helper_ops.py"}
_GUI_MODULES = {"test_pages.py", "test_dashboard.py", "test_main_window.py", "test_ui_layout.py",
                "test_ui_states_perf.py", "test_gui.py", "test_design.py",
                "test_turkish_text.py", "test_integration_ui.py", "test_phase3_ui.py",
                "test_app_startup.py"}
_LINUX_WORDS = ("linux", "nft", "pkexec", "journal", "systemd", "netns", "iptables", "docker")
_WINDOWS_WORDS = ("windows", "_com", "uac", "netsh", "wfw", "pfirewall", "scheduler")


def pytest_collection_modifyitems(config: Any, items: list[Any]) -> None:
    for item in items:
        module = item.path.name
        name = item.name.lower()
        if module in _LINUX_MODULES or any(w in name for w in _LINUX_WORDS):
            item.add_marker(pytest.mark.linux)
        if module in _WINDOWS_MODULES or any(w in name for w in _WINDOWS_WORDS):
            item.add_marker(pytest.mark.windows)
        if module in _GUI_MODULES or {"qtbot", "qapp"} & set(getattr(item, "fixturenames", ())):
            item.add_marker(pytest.mark.gui)
        if "integration" in item.path.parts:
            item.add_marker(pytest.mark.integration)


def resize_or_skip(widget: Any, width: int, height: int) -> None:
    """Pencereyi boyutlandırır. Gerçek bir ekranda (CI'daki Windows gibi) ekran istenen boyuttan
    küçükse işletim sistemi pencereyi sığdırır; o durumda boyuta bağlı test atlanır."""
    from PySide6.QtGui import QGuiApplication

    widget.resize(width, height)
    if QGuiApplication.platformName() == "offscreen":
        return
    screen = widget.screen() or QGuiApplication.primaryScreen()
    avail = screen.availableGeometry().size() if screen else None
    if avail is not None and (avail.width() < width or avail.height() < height):
        pytest.skip(f"Ekran {avail.width()}x{avail.height()}, test {width}x{height} istiyor")
