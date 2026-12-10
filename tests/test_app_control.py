"""Phase 5: uygulama kontrolü. Gerçek firewall'a dokunulmaz (demo backend / sahte COM)."""

from __future__ import annotations

from typing import Any

import pytest

from batcave import helper
from batcave.backends import windows_com as w
from batcave.backends.windows import WindowsFirewallBackend
from batcave.core.errors import FeatureNotSupportedError, ValidationError
from batcave.gui.demo import demo_manager
from batcave.models.application import AppAccess, AppInfo
from batcave.models.connection import ConnectionInfo
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol
from batcave.services.app_control import (
    APP_RULE_DESCRIPTION,
    ApplicationControl,
    ProcessEntry,
    risk_warning,
    rule_base_name,
)
from tests.test_windows_com import FakeComRule, FakePolicy

CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
SSHD = r"C:\Windows\System32\OpenSSH\sshd.exe"


def _conn(exe: str) -> ConnectionInfo:
    return ConnectionInfo("x", 1, "10.0.0.1", 5000, "10.0.0.2", 443, "TCP", "ESTABLISHED",
                          "IPv4", exe)


def _control(platform: str = "windows", procs: list[ProcessEntry] | None = None,
             conns: list[ConnectionInfo] | None = None) -> tuple[ApplicationControl, Any]:
    mgr = demo_manager(platform)
    procs = procs if procs is not None else [ProcessEntry(10, "chrome.exe", CHROME),
                                             ProcessEntry(11, "chrome.exe", CHROME),
                                             ProcessEntry(12, "sshd.exe", SSHD)]
    conns = conns if conns is not None else [_conn(CHROME), _conn(CHROME.upper())]
    ctl = ApplicationControl(mgr, processes=lambda: procs, connections=lambda: conns,
                             read_rules=platform == "windows")
    return ctl, mgr


def _app(ctl: ApplicationControl, name: str) -> AppInfo:
    return next(a for a in ctl.applications() if a.name.lower().startswith(name))


def _app_rules(mgr: Any, path: str) -> list[FirewallRule]:
    return [r for r in mgr.backend.list_rules() if r.program_path.lower() == path.lower()]


def test_lists_running_apps_with_paths_counts_and_case_insensitive_match() -> None:
    ctl, _ = _control()
    chrome = _app(ctl, "chrome")
    assert chrome.path == CHROME and chrome.running == 2 and chrome.connections == 2
    assert chrome.access is AppAccess.NO_RULE and chrome.rules == []
    assert _app(ctl, "sshd").running == 1


def test_block_adds_two_managed_rules_and_replaces_previous() -> None:
    ctl, mgr = _control()
    res = ctl.set_access(CHROME, "chrome.exe", AppAccess.ALLOWED)
    assert len(res.added) == 2 and res.removed == []
    res2 = ctl.set_access(CHROME, "chrome.exe", AppAccess.BLOCKED)
    assert sorted(res2.removed) == sorted(res.added)
    rules = _app_rules(mgr, CHROME)
    assert {(r.direction, r.action) for r in rules} == {(Direction.OUTBOUND, Action.BLOCK),
                                                         (Direction.INBOUND, Action.BLOCK)}
    assert all(r.managed and r.protocol is Protocol.ANY for r in rules)
    assert all(r.description == APP_RULE_DESCRIPTION for r in rules)
    assert {r.id for r in rules} == {s.rule.id for s in mgr.rules.store.all()
                                     if s.rule.program_path == CHROME}
    assert _app(ctl, "chrome").access is AppAccess.BLOCKED


def test_clear_removes_only_batcave_rules() -> None:
    ctl, mgr = _control()
    system = FirewallRule("OpenSSH Server (sshd)", Direction.INBOUND, Action.ALLOW,
                          Protocol.TCP, local_ports="22", program_path=SSHD)
    mgr.backend._rules.append(system)
    ctl.set_access(SSHD, "sshd.exe", AppAccess.BLOCKED)
    ctl.set_access(SSHD, "sshd.exe", AppAccess.NO_RULE)
    remaining = _app_rules(mgr, SSHD)
    assert [r.name for r in remaining] == ["OpenSSH Server (sshd)"] and not remaining[0].managed
    assert _app(ctl, "sshd").access is AppAccess.ALLOWED
    res = ctl.set_access(SSHD, "sshd.exe", AppAccess.NO_RULE)
    assert res.added == [] and res.removed == [] and res.warnings


def test_system_block_rule_is_reported_when_allowing() -> None:
    ctl, mgr = _control()
    mgr.backend._rules.append(FirewallRule("Policy block", Direction.OUTBOUND, Action.BLOCK,
                                           program_path=CHROME))
    assert _app(ctl, "chrome").system_block
    res = ctl.set_access(CHROME, "chrome.exe", AppAccess.ALLOWED)
    assert any("önceliklidir" in m for m in res.warnings)


def test_linux_is_unsupported_and_never_writes() -> None:
    ctl, mgr = _control("linux", procs=[ProcessEntry(1, "firefox", "/usr/bin/firefox")],
                        conns=[])
    assert not ctl.supported
    assert [a.path for a in ctl.applications()] == ["/usr/bin/firefox"]
    before = list(mgr.backend.list_rules())
    with pytest.raises(FeatureNotSupportedError):
        ctl.set_access("/usr/bin/firefox", "firefox", AppAccess.BLOCKED)
    assert mgr.backend.list_rules() == before


def test_risk_warnings_and_rule_names() -> None:
    def app(path: str) -> AppInfo:
        return AppInfo("x", path, AppAccess.NO_RULE)

    assert "uzak" in risk_warning(app(SSHD), AppAccess.BLOCKED)
    assert "sistem" in risk_warning(app(r"C:\Windows\System32\svchost.exe"), AppAccess.BLOCKED)
    assert risk_warning(app(SSHD), AppAccess.ALLOWED) == ""
    assert risk_warning(app(CHROME), AppAccess.BLOCKED) == ""
    assert rule_base_name("My App (x64)+") == "My App _x64"
    assert len(rule_base_name("a" * 100) + " - engelle giden") <= 48


# ---- tek yetkili çağrı (Windows) --------------------------------------------------------


class Recording:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, op: str, params: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((op, params))
        return {"ids": ["aaaaaaaaaaaa", "bbbbbbbbbbbb"]}


def test_windows_backend_sends_one_batch_operation() -> None:
    ex = Recording()
    backend = WindowsFirewallBackend(executor=ex)
    rules = [FirewallRule("a - engelle giden", Direction.OUTBOUND, Action.BLOCK,
                          program_path=CHROME),
             FirewallRule("a - engelle gelen", Direction.INBOUND, Action.BLOCK,
                          program_path=CHROME)]
    ids = backend.apply_batch(rules, ["0123456789ab"])
    assert ids == ["aaaaaaaaaaaa", "bbbbbbbbbbbb"]
    assert len(ex.calls) == 1 and ex.calls[0][0] == "windows.apply_batch"
    assert ex.calls[0][1]["remove"] == ["0123456789ab"]
    assert all("id" not in r or r["id"] is None for r in ex.calls[0][1]["add"])


def test_backend_validates_before_privilege_prompt() -> None:
    ex = Recording()
    with pytest.raises(ValidationError):
        WindowsFirewallBackend(executor=ex).apply_batch(
            [FirewallRule("x", Direction.OUTBOUND, Action.BLOCK, program_path="relative.exe")],
            [])
    assert ex.calls == []


def test_helper_batch_params_validation() -> None:
    rule = FirewallRule("a", Direction.OUTBOUND, Action.BLOCK, program_path=CHROME).to_dict()
    add, remove = helper._batch_params({"add": [rule], "remove": ["0123456789ab"]})
    assert len(add) == 1 and len(add[0][1]) == 12 and remove == ["0123456789ab"]
    for bad in ({"add": [], "remove": []},
                {"add": [rule] * 17, "remove": []},
                {"add": rule, "remove": []},
                {"add": [], "remove": ["0123456789ab", "0123456789ab"]},
                {"add": [], "remove": ["../../etc"]},
                {"add": [], "remove": [], "extra": 1}):
        with pytest.raises(ValidationError):
            helper._batch_params(bad)


def test_helper_batch_rejected_on_wrong_platform() -> None:
    res = helper.dispatch("windows.apply_batch", {"add": [], "remove": ["0123456789ab"]})
    assert res["ok"] is False


# ---- COM: geri alma ---------------------------------------------------------------------


def _managed(rid: str, name: str = "old") -> FakeComRule:
    return FakeComRule(Name=f"{name} [bcv:{rid}]", Grouping="Batcave",
                       Direction=w.DIR_OUT, Action=w.ACTION_ALLOW, ApplicationName=CHROME)


def test_com_batch_adds_then_removes() -> None:
    old = _managed("0123456789ab")
    policy = FakePolicy([old])
    new = FirewallRule("chrome - engelle giden", Direction.OUTBOUND, Action.BLOCK,
                       program_path=CHROME)
    added = w.apply_batch(policy, FakeComRule, [(new, "aaaaaaaaaaaa")], ["0123456789ab"])
    assert added == ["aaaaaaaaaaaa"]
    names = [r.Name for r in policy.Rules]
    assert names == ["chrome - engelle giden [bcv:aaaaaaaaaaaa]"]


def test_com_batch_checks_removals_before_changing_anything() -> None:
    policy = FakePolicy([])
    new = FirewallRule("x", Direction.OUTBOUND, Action.BLOCK, program_path=CHROME)
    with pytest.raises(Exception, match="bulunamadı"):
        w.apply_batch(policy, FakeComRule, [(new, "aaaaaaaaaaaa")], ["0123456789ab"])
    assert list(policy.Rules) == []


def test_com_batch_rolls_back_added_rules_on_failure() -> None:
    old = _managed("0123456789ab")
    policy = FakePolicy([old])
    good = FirewallRule("ok", Direction.OUTBOUND, Action.BLOCK, program_path=CHROME)
    calls = {"n": 0}

    def factory() -> FakeComRule:
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("COM error")
        return FakeComRule()

    with pytest.raises(RuntimeError):
        w.apply_batch(policy, factory, [(good, "aaaaaaaaaaaa"), (good, "bbbbbbbbbbbb")],
                      ["0123456789ab"])
    assert [r.Name for r in policy.Rules] == [old.Name]      # eski kural yerinde, yeni yok


def test_rule_manager_batch_rejects_temporary_rules() -> None:
    mgr = demo_manager("windows")
    with pytest.raises(ValidationError):
        mgr.rules.apply_batch([FirewallRule("t", Direction.OUTBOUND, Action.BLOCK,
                                            program_path=CHROME, temporary=True)], [])


# ---- Sayfa --------------------------------------------------------------------------------


def _apps_page(qtbot: Any, platform: str) -> Any:
    pytest.importorskip("PySide6")
    from batcave.gui.data.applications import DemoApplicationsProvider
    from batcave.gui.pages.applications import ApplicationsPage

    provider = DemoApplicationsProvider(platform)
    page = ApplicationsPage(provider)
    qtbot.addWidget(page)
    page.refresh()
    qtbot.waitUntil(lambda: page.table.rowCount() > 0, timeout=3000)
    return page


def _select(page: Any, text: str) -> None:
    page.search.setText(text)
    page.table.selectRow(0)


def test_page_shows_running_counts_and_scope_filter(qtbot: Any) -> None:
    from batcave.gui.pages.applications import COLUMNS

    page = _apps_page(qtbot, "windows")
    assert "Süreç" in COLUMNS
    page.scope_filter.setCurrentIndex(3)                 # Kuralı olanlar
    assert {a.name for a in page.visible_apps()} == {"chrome.exe", "telemetry.exe", "sshd.exe"}
    page.scope_filter.setCurrentIndex(1)                 # Çalışanlar
    assert all(a.running for a in page.visible_apps())
    assert "telemetry.exe" not in {a.name for a in page.visible_apps()}


def test_page_warns_before_blocking_remote_access_app(qtbot: Any) -> None:
    page = _apps_page(qtbot, "windows")
    _select(page, "sshd")
    page.block_button.click()
    details = page.last_confirm.details.text()
    assert "UYARI" in details and "uzak" in details
    page.last_confirm.reject()


def test_page_allow_explains_inbound_and_emits_event(qtbot: Any) -> None:
    page = _apps_page(qtbot, "windows")
    events: list[tuple[str, str]] = []
    page.access_changed.connect(lambda t, n: events.append((t, n)))
    _select(page, "spotify")
    page.allow_button.click()
    assert "gelen bağlantıları" in page.last_confirm.details.text()
    page.last_confirm.confirm.click()
    qtbot.waitUntil(lambda: bool(events), timeout=3000)
    assert events[0][1] == "Spotify.exe"
    qtbot.waitUntil(lambda: any(a.name == "Spotify.exe" and a.access is AppAccess.ALLOWED
                                and a.managed for a in page._apps), timeout=3000)
    page.table.selectRow(0)
    assert page.clear_button.isEnabled()


def test_page_linux_shows_unsupported_and_disables_actions(qtbot: Any) -> None:
    page = _apps_page(qtbot, "linux")
    assert "desteklenmiyor" in page.banner.title.text()
    _select(page, "spotify")
    assert not (page.allow_button.isEnabled() or page.block_button.isEnabled()
                or page.clear_button.isEnabled())
    assert "oluşturulamaz" in page.action_note.text()


def test_app_change_marks_rules_page_stale_and_logs_event(qtbot: Any) -> None:
    pytest.importorskip("PySide6")
    from batcave.gui.demo import demo_window

    win = demo_window("windows")
    qtbot.addWidget(win)
    win.show()
    win.navigate("rules")
    qtbot.waitUntil(lambda: win.rules_page.table.rowCount() > 0, timeout=3000)
    before = win.rules_page.table.rowCount()
    win.navigate("applications")
    page = win.applications_page
    qtbot.waitUntil(lambda: page.table.rowCount() > 0, timeout=3000)
    _select(page, "notepad")
    page.block_button.click()
    page.last_confirm.confirm.click()
    qtbot.waitUntil(lambda: not win.rules_page._loaded, timeout=3000)
    win.navigate("rules")
    qtbot.waitUntil(lambda: win.rules_page.table.rowCount() == before + 2, timeout=3000)
    assert any("notepad" in e.title for e in win.providers.events.events())
