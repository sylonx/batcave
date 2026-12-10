"""Phase 3: açılış servisi (Linux) ve temizlik görevi (Windows).

Gerçek sisteme dokunulmaz: Linux için geçici dizin + sahte systemctl, Windows için sahte
Task Scheduler COM nesneleri kullanılır.
"""

from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from batcave import helper
from batcave.backends import linux_boot, nft, windows_task
from batcave.core.errors import ValidationError
from batcave.core.platform_info import detect_platform
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol


def _own(rule: FirewallRule) -> dict[str, Any]:
    """add_rule_command çıktısını "list ruleset" öğesine çevirir."""
    obj = dict(nft.add_rule_command(rule)["add"]["rule"])
    obj["handle"] = 5
    return {"rule": obj}


PERM = FirewallRule("Kalıcı SSH", Direction.INBOUND, Action.BLOCK, Protocol.TCP,
                    local_ports="22", source="203.0.113.0/24", id="aaaaaaaaaaaa")
TEMP = FirewallRule("Geçici", Direction.OUTBOUND, Action.BLOCK, id="bbbbbbbbbbbb",
                    temporary=True)
SYSTEM = {"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "handle": 1,
                   "expr": [{"drop": None}]}}


def test_nft_comment_roundtrip_keeps_temporary_flag() -> None:
    assert nft.make_comment("aaaaaaaaaaaa", "Ad") == "batcave:aaaaaaaaaaaa:Ad"
    assert nft.make_comment("aaaaaaaaaaaa", "Ad", True) == "batcave:aaaaaaaaaaaa:t:Ad"
    for rule in (PERM, TEMP):
        back = nft.parse_own_rule(_own(rule)["rule"])
        assert back is not None
        assert (back.name, back.temporary) == (rule.name, rule.temporary)
    # Adı "t" olan kalıcı kural geçici sanılmaz
    t = nft.parse_own_rule(_own(FirewallRule("t", Direction.INBOUND, Action.BLOCK,
                                             id="cccccccccccc"))["rule"])
    assert t is not None and t.name == "t" and not t.temporary
    with pytest.raises(ValidationError):
        nft.make_comment("aaaaaaaaaaaa", "a:b")


def test_restore_document_has_only_own_permanent_rules() -> None:
    doc = linux_boot.restore_document([SYSTEM, _own(PERM), _own(TEMP)])["nftables"]
    assert doc[0] == {"add": {"table": {"family": "inet", "name": "batcave"}}}
    assert doc[1] == {"delete": {"table": {"family": "inet", "name": "batcave"}}}
    rules = [c["add"]["rule"] for c in doc if "rule" in c.get("add", {})]
    assert [r["comment"] for r in rules] == ["batcave:aaaaaaaaaaaa:Kalıcı SSH"]
    for cmd in doc:  # hiçbir komut başka tabloya dokunmaz
        body = next(iter(next(iter(cmd.values())).values()))
        assert body["family"] == "inet"
        assert body.get("table", body.get("name")) == "batcave"


def test_unit_runs_only_trusted_nft_on_root_owned_file(tmp_path: Path) -> None:
    paths = linux_boot.LinuxBootPaths(unit=tmp_path / "u.service", state_dir=tmp_path / "s")
    text = linux_boot.unit_text("/usr/sbin/nft", paths)
    assert f"ExecStart=/usr/sbin/nft -j -f {paths.rules_file}" in text
    assert "python" not in text.lower()
    for bad in ("/home/u/.venv/bin/nft", "nft", "/tmp/nft"):
        with pytest.raises(ValidationError):
            linux_boot.unit_text(bad, paths)


def test_install_sync_uninstall(tmp_path: Path) -> None:
    paths = linux_boot.LinuxBootPaths(unit=tmp_path / "etc" / "batcave-restore.service",
                                      state_dir=tmp_path / "var" / "batcave")
    calls: list[tuple[str, ...]] = []

    def systemctl(*args: str) -> None:
        calls.append(args)

    assert not linux_boot.is_installed(paths)
    assert linux_boot.sync([_own(PERM)], paths) is False   # kurulu değilken dosya yazılmaz
    assert not paths.rules_file.exists()

    linux_boot.install([_own(PERM), _own(TEMP)], "/usr/sbin/nft", paths, systemctl)
    assert linux_boot.is_installed(paths)
    assert calls == [("daemon-reload",), ("enable", linux_boot.UNIT_NAME)]
    if os.name == "posix":                    # Windows dosya izinlerini böyle tutmaz
        assert stat.S_IMODE(paths.rules_file.stat().st_mode) == 0o600
    data = json.loads(paths.rules_file.read_text(encoding="utf-8"))
    assert sum("rule" in c.get("add", {}) for c in data["nftables"]) == 1

    assert linux_boot.sync([], paths) is True              # kural silinince dosya güncellenir
    data = json.loads(paths.rules_file.read_text(encoding="utf-8"))
    assert not any("rule" in c.get("add", {}) for c in data["nftables"])

    assert linux_boot.uninstall(paths, systemctl) is True
    assert not paths.unit.exists() and not paths.rules_file.exists()
    assert calls[-2:] == [("disable", linux_boot.UNIT_NAME), ("daemon-reload",)]


def test_failed_enable_removes_unit(tmp_path: Path) -> None:
    paths = linux_boot.LinuxBootPaths(unit=tmp_path / "u.service", state_dir=tmp_path / "s")

    def failing(*args: str) -> None:
        if args[0] == "enable":
            raise linux_boot.BootHookError("enable başarısız")

    with pytest.raises(linux_boot.BootHookError):
        linux_boot.install([], "/usr/sbin/nft", paths, failing)
    assert not linux_boot.is_installed(paths)


@pytest.fixture
def on_linux(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> linux_boot.LinuxBootPaths:
    monkeypatch.setattr(helper, "detect_platform", lambda: detect_platform("linux"))
    paths = linux_boot.LinuxBootPaths(unit=tmp_path / "u.service", state_dir=tmp_path / "s")
    monkeypatch.setattr(linux_boot, "DEFAULT_PATHS", paths)
    monkeypatch.setattr(linux_boot, "_systemctl", lambda *a: None)
    return paths


class FakeRunner:
    nft_path = "/usr/sbin/nft"

    def __init__(self) -> None:
        self.items: list[Any] = []

    def list_ruleset(self) -> list[Any]:
        return list(self.items)

    def apply(self, cmds: list[Any]) -> None:
        for c in cmds:
            if "rule" in c.get("add", {}):
                obj = dict(c["add"]["rule"], handle=len(self.items) + 1)
                self.items.append({"rule": obj})
            elif "rule" in c.get("delete", {}):
                h = c["delete"]["rule"]["handle"]
                self.items = [i for i in self.items if i["rule"]["handle"] != h]


def test_helper_installs_boot_hook_with_rule(on_linux: linux_boot.LinuxBootPaths,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    runner = FakeRunner()
    monkeypatch.setattr(helper, "_nft", lambda: runner)
    rule = {"name": "Kalıcı", "direction": "inbound", "action": "block"}
    r = helper.dispatch("linux.add_rule", {"rule": rule})
    assert r["ok"] and r["result"]["boot_hook"] == "absent"
    r = helper.dispatch("linux.add_rule", {"rule": rule, "boot_hook": True})
    assert r["ok"] and r["result"]["boot_hook"] == "installed"
    assert linux_boot.is_installed(on_linux)
    data = json.loads(on_linux.rules_file.read_text(encoding="utf-8"))
    assert sum("rule" in c.get("add", {}) for c in data["nftables"]) == 2

    rid = r["result"]["id"]
    r = helper.dispatch("linux.remove_rule", {"id": rid})
    assert r["ok"] and r["result"]["boot_hook"] == "synced"
    data = json.loads(on_linux.rules_file.read_text(encoding="utf-8"))
    assert sum("rule" in c.get("add", {}) for c in data["nftables"]) == 1

    r = helper.dispatch("linux.add_rule", {"rule": rule, "boot_hook": "evet"})
    assert not r["ok"] and r["kind"] == "ValidationError"
    r = helper.dispatch("linux.uninstall_boot_hook", {})
    assert r["ok"] and r["result"]["removed"] is True


def test_boot_hook_failure_is_reported_not_swallowed(
        on_linux: linux_boot.LinuxBootPaths, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = FakeRunner()
    monkeypatch.setattr(helper, "_nft", lambda: runner)

    def boom(*a: Any, **k: Any) -> None:
        raise linux_boot.BootHookError("systemctl bulunamadı")

    monkeypatch.setattr(linux_boot, "install", boom)
    r = helper.dispatch("linux.add_rule", {"rule": {
        "name": "x", "direction": "inbound", "action": "block"}, "boot_hook": True})
    assert r["ok"] and r["result"]["id"]                      # kural uygulandı
    assert r["result"]["boot_hook"] == "failed"
    assert "systemctl" in r["result"]["boot_hook_error"]


# ---- Windows ---------------------------------------------------------------------------


class ComError(Exception):
    pass


def _com_error(scode: int) -> ComError:
    """pywin32'nin geç bağlı (IDispatch) çağrılarda attığı biçim: dış kod DISP_E_EXCEPTION,
    asıl HRESULT excepinfo[5] içinde (gerçek Windows'ta görüldü)."""
    return ComError(-2147352567, "Özel durum oluştu.", (0, None, None, None, 0, scode), None)


class FakeFolder:
    def __init__(self) -> None:
        self.tasks: dict[str, Any] = {}

    def RegisterTaskDefinition(self, name: str, td: Any, flags: int, user: str,  # noqa: N802
                               pwd: Any, logon: int) -> None:
        self.tasks[name] = (td, flags, user, logon)

    def GetTask(self, name: str) -> Any:  # noqa: N802
        if name not in self.tasks:
            raise _com_error(-2147024894)
        return self.tasks[name]

    def DeleteTask(self, name: str, flags: int) -> None:  # noqa: N802
        if name not in self.tasks:
            raise _com_error(-2147024894)
        del self.tasks[name]


class Obj:
    def __init__(self) -> None:
        self.items: list[Any] = []

    def Create(self, kind: int) -> Any:  # noqa: N802
        o = Obj()
        o.kind = kind  # type: ignore[attr-defined]
        self.items.append(o)
        return o


class FakeScheduler:
    def __init__(self, denied: bool = False) -> None:
        self.folders: dict[str, FakeFolder] = {}
        self.denied = denied

    def GetFolder(self, path: str) -> Any:  # noqa: N802
        if self.denied and path != "\\":
            raise _com_error(-2147024891)
        if path == "\\":
            sched = self

            class Root:
                def CreateFolder(self, p: str) -> FakeFolder:  # noqa: N802
                    sched.folders[p] = FakeFolder()
                    return sched.folders[p]
            return Root()
        if path not in self.folders:
            raise _com_error(-2147024894)
        return self.folders[path]

    def NewTask(self, flags: int) -> Any:  # noqa: N802
        td = Obj()
        td.RegistrationInfo = Obj()  # type: ignore[attr-defined]
        td.Settings = Obj()  # type: ignore[attr-defined]
        td.Principal = Obj()  # type: ignore[attr-defined]
        td.Triggers = Obj()  # type: ignore[attr-defined]
        td.Actions = Obj()  # type: ignore[attr-defined]
        return td


def test_cleanup_script_targets_only_temporary_batcave_rules() -> None:
    script = windows_task.CLEANUP_SCRIPT
    assert "-Group 'Batcave'" in script and ":t\\]$" in script
    assert "Remove-NetFirewallRule" in script
    decoded = base64.b64decode(windows_task.encoded_command()).decode("utf-16-le")
    assert decoded == script
    import re
    pattern = re.compile(r"\[bcv:[0-9a-f]{12}:t\]$")
    assert pattern.search("Engelle [bcv:0123456789ab:t]")
    assert not pattern.search("Engelle [bcv:0123456789ab]")


def test_task_install_status_uninstall() -> None:
    sched = FakeScheduler()
    assert windows_task.is_installed(sched) is False
    ps = windows_task.powershell_path(lambda: r"C:\Windows\System32")
    assert ps == r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    windows_task.install(sched, ps)
    td, flags, user, logon = sched.folders["\\Batcave"].tasks["RemoveTemporaryRules"]
    assert user == "SYSTEM" and logon == windows_task.TASK_LOGON_SERVICE_ACCOUNT
    assert td.Triggers.items[0].kind == windows_task.TASK_TRIGGER_BOOT
    action = td.Actions.items[0]
    assert action.Path == ps and "-EncodedCommand" in action.Arguments
    assert windows_task.is_installed(sched) is True
    windows_task.install(sched, ps)                      # idempotent
    assert windows_task.uninstall(sched) is True
    assert windows_task.is_installed(sched) is False
    assert windows_task.uninstall(sched) is False
    assert windows_task.is_installed(FakeScheduler(denied=True)) is None


def test_not_found_recognises_both_com_error_shapes() -> None:
    from batcave.backends import windows_task as t

    assert t._not_found(_com_error(-2147024894))           # pywin32 IDispatch biçimi
    assert t._not_found(_com_error(-2147024893))
    assert t._not_found(ComError(-2147024894, "doğrudan"))  # HRESULT ilk argümanda
    assert not t._not_found(_com_error(-2147024891))       # erişim engellendi
    assert not t._not_found(ComError("metin"))
    assert not t._not_found(ComError(-2147352567, "x", None, None))


def test_windows_boot_hook_failure_is_reported_not_raised(monkeypatch: Any) -> None:
    """Gerçek Windows hatası: görev klasörü yokken COM hatası tüm 'kural ekle' işlemini
    başarısız gösteriyordu, oysa kural eklenmişti. Artık yalnızca açılış adımı başarısız."""
    from batcave import helper
    from batcave.backends import windows_task as t

    def boom(*_: Any) -> None:
        raise _com_error(-2147024891)

    monkeypatch.setattr(t, "scheduler_session", lambda: FakeScheduler())
    monkeypatch.setattr(t, "powershell_path", lambda: "C:\\\\ps.exe")
    monkeypatch.setattr(t, "install", boom)
    res = helper._windows_boot_hook()
    assert res["boot_hook"] == "failed" and "-2147024891" in res["boot_hook_error"]


def test_windows_boot_hook_creates_missing_task_folder(monkeypatch: Any) -> None:
    from batcave import helper
    from batcave.backends import windows_task as t

    sched = FakeScheduler()
    monkeypatch.setattr(t, "scheduler_session", lambda: sched)
    monkeypatch.setattr(t, "powershell_path", lambda: "C:\\\\ps.exe")
    assert helper._windows_boot_hook() == {"boot_hook": "installed"}
    assert t.TASK_NAME in sched.folders[t.TASK_FOLDER].tasks
