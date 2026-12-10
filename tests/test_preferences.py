"""v0.3.0 tercihleri: tepsi, oturumda başlatma, bildirimler, animasyon, menü, grafik geçmişi."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from PySide6.QtGui import QCloseEvent

from batcave.gui import motion
from batcave.gui.components.charts import TrafficSampler
from batcave.gui.data.providers import PageProviders
from batcave.gui.data.settings import SETTINGS, ManagerSettingsProvider
from batcave.gui.demo import demo_manager
from batcave.gui.main_window import MainWindow
from batcave.gui.themes import Status
from batcave.gui.tray import TrayIcon
from batcave.services.autostart import (
    MARKER,
    LinuxAutostart,
    WindowsAutostart,
    desktop_exec,
)
from batcave.services.settings_manager import Settings, SettingsManager

NEW_KEYS = ("minimize_to_tray", "animations", "sidebar_collapsed", "notify_blocked",
            "notify_rule_change", "desktop_notifications", "history_window",
            "start_on_login", "start_minimized")


@pytest.fixture(autouse=True)
def _restore_motion() -> Any:
    yield
    motion.set_animations_enabled(True)


# ---- ayar modeli -------------------------------------------------------------------------


def test_former_coming_soon_settings_are_editable() -> None:
    defs = {d.key: d for d in SETTINGS}
    for key in NEW_KEYS:
        assert defs[key].editable, key
    assert [c[0] for c in defs["history_window"].choices] == ["300", "900", "1800", "3600"]


def test_settings_validate_new_fields() -> None:
    Settings(history_window="3600", minimize_to_tray=True).validate()
    with pytest.raises(ValueError):
        Settings(history_window="42").validate()
    with pytest.raises(ValueError):
        Settings(animations="yes").validate()  # type: ignore[arg-type]


def test_old_settings_file_gets_defaults(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"language": "tr", "refresh_interval_ms": 2000}),
                    encoding="utf-8")
    s = SettingsManager(path).load()
    assert (s.animations, s.minimize_to_tray, s.history_window) == (True, False, "300")


def test_new_settings_are_saved(tmp_path: Path) -> None:
    mgr = SettingsManager(tmp_path / "settings.json")
    ManagerSettingsProvider(mgr).save({"minimize_to_tray": True, "history_window": "900",
                                       "animations": False})
    raw = json.loads((tmp_path / "settings.json").read_text(encoding="utf-8"))
    assert raw["minimize_to_tray"] is True and raw["history_window"] == "900"
    assert raw["animations"] is False


# ---- oturumda başlatma ---------------------------------------------------------------------


def test_linux_autostart_writes_and_removes_only_its_own_file(tmp_path: Path) -> None:
    a = LinuxAutostart(tmp_path, ["/usr/bin/batcave"])
    assert not a.is_enabled()
    a.set_enabled(True)
    text = a.path.read_text(encoding="utf-8")
    assert "Exec=/usr/bin/batcave" in text and MARKER in text.splitlines()
    assert a.is_enabled()
    a.set_enabled(False)
    assert not a.path.exists() and not a.is_enabled()
    a.set_enabled(False)  # zaten yok: sorun değil


def test_linux_autostart_never_touches_foreign_file(tmp_path: Path) -> None:
    a = LinuxAutostart(tmp_path, ["/usr/bin/batcave"])
    a.path.parent.mkdir(parents=True)
    a.path.write_text("[Desktop Entry]\nExec=benim-betigim\n", encoding="utf-8")
    assert not a.is_enabled()
    for value in (True, False):
        with pytest.raises(OSError):
            a.set_enabled(value)
    assert a.path.read_text(encoding="utf-8") == "[Desktop Entry]\nExec=benim-betigim\n"


def test_desktop_exec_quotes_paths() -> None:
    assert desktop_exec(["/usr/bin/batcave"]) == "/usr/bin/batcave"
    assert desktop_exec(["/home/a b/py", "-m", "batcave"]) == '"/home/a b/py" -m batcave'
    assert desktop_exec(['/x/"$y', "50%"]) == '"/x/\\\\"\\\\$y" 50%%'


class FakeRegistry:
    def __init__(self) -> None:
        self.value: str | None = None
        self.calls: list[str] = []

    def read(self) -> str | None:
        return self.value

    def write(self, value: str) -> None:
        self.calls.append("write")
        self.value = value

    def delete(self) -> None:
        self.calls.append("delete")
        self.value = None


def test_windows_autostart_uses_current_user_run_value() -> None:
    reg = FakeRegistry()
    a = WindowsAutostart(reg, [r"C:\Program Files\Batcave\Batcave.exe"])
    assert a.location.startswith("HKCU\\") and not a.is_enabled()
    a.set_enabled(True)
    assert reg.value == r'"C:\Program Files\Batcave\Batcave.exe"' and a.is_enabled()
    a.set_enabled(False)
    a.set_enabled(False)
    assert reg.calls == ["write", "delete"]


class FakeAutostart:
    location = "fake"

    def __init__(self, enabled: bool = False, fail: bool = False) -> None:
        self.enabled = enabled
        self.fail = fail

    def is_enabled(self) -> bool:
        return self.enabled

    def set_enabled(self, enabled: bool) -> None:
        if self.fail:
            raise OSError("yazılamadı")
        self.enabled = enabled


def test_provider_shows_real_autostart_state_and_applies_it(tmp_path: Path) -> None:
    auto = FakeAutostart(enabled=True)
    p = ManagerSettingsProvider(SettingsManager(tmp_path / "s.json"), auto)
    assert p.load()["start_on_login"] is True  # dosyada False, gerçek durum açık
    p.save({"start_on_login": False})
    assert auto.enabled is False and p.load()["start_on_login"] is False


def test_provider_autostart_failure_keeps_settings_unsaved(tmp_path: Path) -> None:
    path = tmp_path / "s.json"
    p = ManagerSettingsProvider(SettingsManager(path), FakeAutostart(fail=True))
    with pytest.raises(OSError):
        p.save({"start_on_login": True, "animations": False})
    assert not path.exists()


def test_provider_reverts_autostart_if_file_save_fails(tmp_path: Path) -> None:
    mgr = SettingsManager(tmp_path / "s.json")
    auto = FakeAutostart()

    def broken() -> None:
        raise OSError("disk dolu")

    mgr.save = broken  # type: ignore[method-assign]
    with pytest.raises(OSError):
        ManagerSettingsProvider(mgr, auto).save({"start_on_login": True})
    assert auto.enabled is False


# ---- grafik geçmişi ---------------------------------------------------------------------


def test_sampler_history_resize_keeps_latest_samples(qapp: Any) -> None:
    s = TrafficSampler(None, history=300)
    s.up[:] = np.arange(300)
    s.set_history(900)
    assert s.history == 900 and s.up[-1] == 299 and s.up[0] == 0
    s.set_history(300)
    assert s.history == 300 and s.up[-1] == 299 and s.up[0] == 0


# ---- ana pencere --------------------------------------------------------------------------


def _window(qtbot: Any, family: str = "linux", **values: object) -> MainWindow:
    mgr = demo_manager(family)
    settings = ManagerSettingsProvider()
    if values:
        settings.save(values)
    w = MainWindow(mgr, providers=replace(PageProviders.live(mgr), settings=settings))
    qtbot.addWidget(w)
    w.resize(1440, 900)
    return w


@pytest.fixture
def tray_ok(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    """Ekran dışı testlerde sistem tepsisi yoktur; varmış gibi davranan sahte tepsi."""
    shown: list[tuple[str, str]] = []
    state = {"visible": False}
    monkeypatch.setattr(TrayIcon, "available", property(lambda self: True))
    monkeypatch.setattr(TrayIcon, "visible", property(lambda self: state["visible"]))
    monkeypatch.setattr(TrayIcon, "set_visible",
                        lambda self, v: state.__setitem__("visible", bool(v)))

    def message(self: TrayIcon, title: str, msg: str, status: Status = Status.INFO) -> bool:
        shown.append((title, msg))
        return True

    monkeypatch.setattr(TrayIcon, "message", message)
    return shown


def test_preferences_apply_on_startup(qtbot: Any) -> None:
    w = _window(qtbot, animations=False, sidebar_collapsed=True, history_window="1800")
    assert motion.animations_enabled() is False
    assert w.sidebar.collapsed
    assert w.dashboard.sampler.history == 1800 and w.monitor_page.sampler.history == 1800
    labels = [w.dashboard.traffic_card.range_select.itemText(i)
              for i in range(w.dashboard.traffic_card.range_select.count())]
    assert labels == ["Son 1 dakika", "Son 5 dakika", "Son 15 dakika", "Son 30 dakika"]


def test_saving_settings_applies_runtime_preferences(qtbot: Any) -> None:
    w = _window(qtbot)
    assert motion.animations_enabled() is True
    w.settings_page._values.update({"animations": False, "history_window": "3600"})
    assert w.settings_page.save()
    assert motion.animations_enabled() is False
    assert w.dashboard.sampler.history == 3600


def test_rule_change_notifications_follow_setting(qtbot: Any) -> None:
    w = _window(qtbot, notify_rule_change=False)
    w.show()
    w.rules_page.notify.emit("Kural eklendi", "SSH", Status.SUCCESS)
    assert w.toasts.visible_count == 0 and w.notifications.items[0].title == "Kural eklendi"
    w.rules_page.notify.emit("Kural eklenemedi", "hata", Status.DANGER)
    assert w.toasts.visible_count == 1  # hatalar her zaman gösterilir


def test_blocked_notifications_follow_setting(qtbot: Any) -> None:
    w = _window(qtbot)
    w.dashboard.blocked_increased.emit(3)
    assert w.notifications.items[0].message == "Bugün 3 yeni bağlantı engellendi."
    w.apply_preferences({"notify_blocked": False})
    before = len(w.notifications.items)
    w.dashboard.blocked_increased.emit(2)
    assert len(w.notifications.items) == before


def test_dashboard_reports_blocked_increase_only_after_first_read(qtbot: Any) -> None:
    from batcave.gui.data.dashboard import Counters

    w = _window(qtbot)
    seen: list[int] = []
    w.dashboard.blocked_increased.connect(seen.append)
    for blocked in (5, 5, 8, 2):
        w.dashboard._on_counters(Counters(1, blocked, 0))
    assert seen == [3]


def test_close_hides_to_tray_and_quit_really_closes(qtbot: Any,
                                                    tray_ok: list[tuple[str, str]]) -> None:
    w = _window(qtbot, minimize_to_tray=True)
    w.show()
    assert w.tray.visible and w.tray_active
    w.close()
    assert not w.isVisible() and len(tray_ok) == 1  # bilgi bir kez gösterilir
    w.restore_from_tray()
    assert w.isVisible()
    w.close()
    assert len(tray_ok) == 1
    w.quit_app()
    event = QCloseEvent()
    w.closeEvent(event)
    assert event.isAccepted() and not w.tray.visible


def test_close_without_tray_setting_closes(qtbot: Any, tray_ok: Any) -> None:
    w = _window(qtbot)
    w.show()
    assert not w.tray.visible
    event = QCloseEvent()
    w.closeEvent(event)
    assert event.isAccepted()


def test_tray_unavailable_means_window_really_closes(qtbot: Any) -> None:
    w = _window(qtbot, minimize_to_tray=True)
    w.show()
    if w.tray.available:
        pytest.skip("Bu ortamda gerçek sistem tepsisi var")
    assert not w.tray_active
    event = QCloseEvent()
    w.closeEvent(event)
    assert event.isAccepted()


def test_start_minimized_goes_to_tray_or_taskbar(qtbot: Any, tray_ok: Any) -> None:
    w = _window(qtbot, start_minimized=True, minimize_to_tray=True)
    w.show_initial()
    assert not w.isVisible() and tray_ok
    w2 = _window(qtbot, start_minimized=True)
    w2.show_initial()
    assert w2.isMinimized()
    w3 = _window(qtbot)
    w3.show_initial()
    assert w3.isVisible() and not w3.isMinimized()


def test_desktop_notifications_only_when_window_in_background(
        qtbot: Any, tray_ok: list[tuple[str, str]]) -> None:
    w = _window(qtbot, desktop_notifications=True)
    assert w.tray.visible
    w.hide()
    w.notifications.notify("Kural eklendi", "SSH", Status.SUCCESS)
    assert tray_ok == [("Kural eklendi", "SSH")]
    w.apply_preferences({"desktop_notifications": False})
    w.notifications.notify("Başka", "", Status.INFO)
    assert len(tray_ok) == 1


def test_missing_tray_is_reported_when_enabling(qtbot: Any,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(TrayIcon, "available", property(lambda self: False))
    w = _window(qtbot)
    w.settings_page._values["minimize_to_tray"] = True
    assert w.settings_page.save()
    assert any(n.title == "Sistem tepsisi bulunamadı" for n in w.notifications.items)
