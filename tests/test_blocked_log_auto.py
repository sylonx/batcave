"""Engellenen bağlantıların otomatik okunması (sahte dosyalar ve systemctl; sisteme dokunulmaz)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from batcave import helper
from batcave.backends import log_export
from batcave.backends import packet_log as pl
from batcave.gui.demo import demo_manager
from batcave.i18n import tr
from batcave.models.event import EventCategory
from batcave.models.firewall import Action, Direction, FirewallRule
from batcave.services.connection_log import (
    LINUX_EXPORT_KEY,
    WINDOWS_EXPORT_KEY,
    ConnectionLogImporter,
)
from batcave.services.database_manager import DatabaseManager
from batcave.services.log_manager import LogManager

RID = "0123456789ab"
KLINE = (f"BCV:{RID}:B IN=eth0 OUT= MAC=00:11 SRC=203.0.113.45 DST=192.168.1.24 LEN=60 "
         "TOS=0x00 TTL=52 ID=0 DF PROTO=TCP SPT={spt} DPT=22 WINDOW=64240 SYN URGP=0")
PF_HEADER = ("#Version: 1.5\n#Software: Microsoft Windows Firewall\n#Time Format: Local\n"
             "#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags "
             "tcpsyn tcpack tcpwin icmptype icmpcode info path\n\n")
PF_LINE = ("2026-12-10 15:04:{sec:02d} DROP TCP 203.0.113.45 192.168.1.24 51544 3389 52 S 1 0 "
           "64240 - - - RECEIVE\n")


def _logs() -> LogManager:
    db = DatabaseManager(":memory:")
    db.initialize()
    return LogManager(db)


def _journal_line(spt: int, ts: int) -> str:
    return json.dumps({"MESSAGE": KLINE.format(spt=spt), "__REALTIME_TIMESTAMP": str(ts),
                       "__CURSOR": f"s=1;i={spt}"}) + "\n"


def test_unit_is_fixed_sandboxed_and_rejects_untrusted_journalctl() -> None:
    text = log_export.linux_unit_text("/usr/bin/journalctl")
    assert "ExecStart=/usr/bin/journalctl -k -f -o json --output-fields=MESSAGE --no-pager " \
           "--since=now --grep=BCV:" in text
    assert "StandardOutput=truncate:/var/log/batcave/packets.jsonl" in text
    for line in ("RuntimeMaxSec=1d", "NoNewPrivileges=yes", "ProtectSystem=strict",
                 "PrivateNetwork=yes", "ProtectHome=yes"):
        assert line in text
    assert "#" not in text and "sh -c" not in text
    with pytest.raises(log_export.LogExportError):
        log_export.linux_unit_text("/tmp/journalctl")


@pytest.mark.skipif(os.name != "posix", reason="POSIX dosya izinleri")
def test_linux_install_and_uninstall(tmp_path: Path) -> None:
    paths = log_export.LinuxLogPaths(tmp_path / "unit.service", tmp_path / "log" / "p.jsonl")
    calls: list[tuple[str, ...]] = []
    run = lambda *a: calls.append(a)  # noqa: E731
    assert not log_export.linux_installed(paths)
    log_export.linux_install(paths, run, "/usr/bin/journalctl")
    assert log_export.linux_installed(paths)
    assert calls == [("daemon-reload",), ("enable", "--now", "batcave-logd.service"),
                     ("restart", "batcave-logd.service")]
    assert (paths.unit.stat().st_mode & 0o777) == 0o644
    assert paths.log_file.parent.is_dir()
    assert (paths.log_file.parent.stat().st_mode & 0o777) == 0o755
    paths.log_file.write_text("x\n")
    assert log_export.linux_uninstall(paths, run)
    assert not paths.unit.exists() and not paths.log_file.exists()
    assert calls[-2:] == [("disable", "--now", "batcave-logd.service"), ("daemon-reload",)]
    assert log_export.linux_uninstall(paths, run) is False


def test_linux_install_rolls_back_unit_when_systemctl_fails(tmp_path: Path) -> None:
    paths = log_export.LinuxLogPaths(tmp_path / "unit.service", tmp_path / "p.jsonl")

    def fail(*a: str) -> None:
        raise log_export.LogExportError("enable başarısız")

    with pytest.raises(log_export.LogExportError):
        log_export.linux_install(paths, fail, "/usr/bin/journalctl")
    assert not paths.unit.exists()


def test_read_new_tracks_position_partial_lines_and_reset(tmp_path: Path) -> None:
    f = tmp_path / "log"
    assert log_export.read_new(f, None) == ("", "")
    f.write_bytes(b"a\nb\nyar")
    text, pos = log_export.read_new(f, None)
    assert text == "a\nb\n"
    assert log_export.read_new(f, pos)[0] == ""
    with f.open("ab") as fh:
        fh.write(b"im\nc\n")
    text, pos = log_export.read_new(f, pos)
    assert text == "yarim\nc\n"
    f.unlink()
    f.write_bytes(b"yeni\n")
    assert log_export.read_new(f, pos)[0] == "yeni\n"
    assert log_export.read_new(f, "bozuk")[0] == "yeni\n"


def test_icacls_and_netsh_arguments_are_fixed(tmp_path: Path) -> None:
    argv = log_export.icacls_argv("C:\\Windows\\System32\\icacls.exe", tmp_path)
    assert argv[:3] == ["C:\\Windows\\System32\\icacls.exe", str(tmp_path), "/inheritance:r"]
    assert "*S-1-5-32-545:(OI)(CI)RX" in argv and "NT SERVICE\\mpssvc:(OI)(CI)M" in argv
    cmds = log_export.netsh_log_argv("netsh.exe", "C:\\ProgramData\\Batcave\\x.log")
    assert cmds[0][-2:] == ["filename", "C:\\ProgramData\\Batcave\\x.log"]
    assert cmds[-1][-2:] == ["droppedconnections", "enable"]
    assert all("allowedconnections" not in c for c in cmds)
    assert log_export.windows_restore_argv("netsh.exe")[0][-1] == log_export.WINDOWS_DEFAULT_LOG


def test_run_checked_reports_failures() -> None:
    class Res:
        def __init__(self, code: int) -> None:
            self.returncode, self.stdout, self.stderr = code, "", "erişim engellendi"

    log_export.run_checked([["a"]], lambda *a, **k: Res(0))
    with pytest.raises(log_export.LogExportError, match="erişim engellendi"):
        log_export.run_checked([["a"]], lambda *a, **k: Res(1))


def _linux(tmp_path: Path, installed: bool = True) -> tuple[ConnectionLogImporter, LogManager,
                                                             Path]:
    mgr = demo_manager("linux")
    mgr.rules.store.save(FirewallRule("SSH engelle", Direction.INBOUND, Action.BLOCK,
                                      id=RID, managed=True, log=True))
    logs = _logs()
    f = tmp_path / "packets.jsonl"
    imp = ConnectionLogImporter(mgr, logs, kernel_log_readable=lambda: False,
                                linux_export_file=f, linux_export_installed=lambda: installed)
    return imp, logs, f


def test_linux_auto_import_reads_only_new_entries(tmp_path: Path) -> None:
    imp, logs, f = _linux(tmp_path)
    st = imp.status()
    assert not st.auto and st.auto_installable
    assert tr(" Otomatik okuma kurulu ama çalışmıyor (kayıt dosyası oluşmadı). "
              "Onarmak için yeniden kurun.") in st.summary
    assert imp.auto_ready()
    assert imp.import_new().added == 0
    f.write_text("")
    st = imp.status()
    assert st.auto and not st.needs_prompt and not st.auto_installable
    f.write_text(_journal_line(50000, 1_765_360_800_000_000) + "çöp\n")
    res = imp.import_new()
    assert (res.read, res.added) == (1, 1)
    assert logs.get_meta(LINUX_EXPORT_KEY)
    assert imp.import_new().added == 0
    with f.open("a") as fh:
        fh.write(_journal_line(50001, 1_765_360_801_000_000))
    assert imp.import_new().added == 1
    blocked = [e for e in logs.recent() if e.category is EventCategory.BLOCKED]
    assert len(blocked) == 2 and blocked[0].rule == "SSH engelle" and blocked[0].port == 22


def test_linux_without_auto_offers_setup(tmp_path: Path) -> None:
    imp, _, _ = _linux(tmp_path, installed=False)
    st = imp.status()
    assert st.needs_prompt and st.auto_installable and not st.auto
    assert not imp.auto_ready()


def test_install_auto_calls_backend_and_records_event(tmp_path: Path) -> None:
    imp, logs, _ = _linux(tmp_path, installed=False)
    calls: list[str] = []
    imp._manager.backend.install_log_export = lambda: calls.append("install")  # type: ignore[attr-defined]
    imp.install_auto()
    assert calls == ["install"]
    assert logs.recent()[0].category is EventCategory.SYSTEM


def test_unlogged_block_rules_and_enable(tmp_path: Path) -> None:
    imp, _, _ = _linux(tmp_path)
    mgr = imp._manager
    mgr.rules.store.save(FirewallRule("Telnet engelle", Direction.INBOUND, Action.BLOCK,
                                      id="aaaaaaaaaaaa", managed=True, log=False))
    mgr.rules.store.save(FirewallRule("Web izin", Direction.INBOUND, Action.ALLOW,
                                      id="bbbbbbbbbbbb", managed=True, log=False))
    names = [r.name for r in imp.unlogged_block_rules()]
    assert "Telnet engelle" in names and "Web izin" not in names and "SSH engelle" not in names
    assert all(r.action is Action.BLOCK and not r.log for r in imp.unlogged_block_rules())
    updated: list[tuple[str, bool]] = []
    mgr.rules.update = lambda rid, rule: updated.append((rid, rule.log))  # type: ignore[method-assign]
    assert imp.enable_block_logging() == len(names)
    assert ("aaaaaaaaaaaa", True) in updated and all(log for _, log in updated)


def test_windows_auto_import_from_batcave_folder(tmp_path: Path) -> None:
    mgr = demo_manager("windows")
    f = tmp_path / "Batcave" / "firewall-log" / "pfirewall.log"
    f.parent.mkdir(parents=True)
    settings = pl.WindowsLogSettings(True, False, (str(f),) * 3)
    mgr.backend.log_settings = lambda: settings  # type: ignore[attr-defined]
    logs = _logs()
    imp = ConnectionLogImporter(mgr, logs, windows_export_file=lambda: f)
    st = imp.status()
    assert st.auto and not st.needs_prompt
    f.write_text(PF_HEADER + PF_LINE.format(sec=1), encoding="utf-8")
    assert imp.import_new().added == 1
    assert logs.get_meta(WINDOWS_EXPORT_KEY)
    with f.open("a", encoding="utf-8") as fh:
        fh.write(PF_LINE.format(sec=2))
    assert imp.import_new().added == 1
    assert imp.import_new().added == 0


def test_windows_default_log_path_is_not_auto(tmp_path: Path) -> None:
    mgr = demo_manager("windows")
    settings = pl.WindowsLogSettings(True, False, ("C:\\Windows\\pfirewall.log",))
    mgr.backend.log_settings = lambda: settings  # type: ignore[attr-defined]
    imp = ConnectionLogImporter(mgr, _logs(), windows_export_file=lambda: tmp_path / "x.log")
    st = imp.status()
    assert not st.auto and st.needs_prompt and st.auto_installable
    assert imp.import_new(privileged=False).read == 0


def test_helper_log_export_ops_take_no_parameters(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(helper, "_require", lambda family: None)
    monkeypatch.setattr(log_export, "linux_install", lambda: calls.append("install"))
    monkeypatch.setattr(log_export, "linux_uninstall", lambda: calls.append("remove") or True)
    assert helper.dispatch("linux.install_log_export", {"unit": "x"})["ok"] is False
    assert helper.dispatch("linux.install_log_export", {})["ok"]
    assert helper.dispatch("linux.uninstall_log_export", {})["result"] == {"removed": True}
    assert calls == ["install", "remove"]


def test_rule_dialog_logs_new_block_rules_by_default(qtbot: Any) -> None:
    from batcave.gui.pages.rule_dialog import RuleDialog

    dlg = RuleDialog(supports_logging=True)
    qtbot.addWidget(dlg)
    assert not dlg.log.isChecked()
    dlg.action.set_value(1)
    assert dlg.log.isChecked()
    dlg.log.click()
    dlg.action.set_value(0)
    dlg.action.set_value(1)
    assert not dlg.log.isChecked()
    win = RuleDialog(supports_logging=False)
    qtbot.addWidget(win)
    win.action.set_value(1)
    assert not win.log.isChecked()


def test_rule_dialog_fits_small_screen_and_warning_can_be_dismissed(qtbot: Any) -> None:
    from PySide6.QtCore import QRect

    from batcave.gui.components import dialogs
    from batcave.gui.pages.rule_dialog import RuleDialog

    original = dialogs.Dialog.available_geometry
    dialogs.Dialog.available_geometry = lambda self: QRect(0, 0, 1366, 600)  # type: ignore[method-assign]
    try:
        dlg = RuleDialog(supports_logging=True)
        qtbot.addWidget(dlg)
        dlg.show()
        dlg.action.set_value(1)
        dlg.local_ports.input.setText("22")
        assert dlg.risk.isVisible()
        assert dlg.height() <= 600
        bottom = dlg.save.mapTo(dlg, dlg.save.rect().bottomLeft()).y()
        assert bottom < dlg.height()
        dlg.risk_close.click()
        assert not dlg.risk.isVisible() and dlg.is_risky
        dlg.local_ports.input.setText("3389")
        assert dlg.risk.isVisible()
    finally:
        dialogs.Dialog.available_geometry = original  # type: ignore[method-assign]


def test_read_new_skips_windows_nul_padding(tmp_path: Path) -> None:
    f = tmp_path / "pfirewall.log"
    f.write_bytes(b"#Fields: x\r\n" + b"\x00" * 50 + b"2026-12-15 DROP\r\n")
    text, pos = log_export.read_new(f, None)
    assert "\x00" not in text and text.endswith("2026-12-15 DROP\r\n")
    assert log_export.read_new(f, pos)[0] == ""


def test_read_rotated_returns_rest_of_old_file(tmp_path: Path) -> None:
    f = tmp_path / "pfirewall.log"
    f.write_bytes(b"a\r\n")
    _, pos = log_export.read_new(f, None)
    with f.open("ab") as fh:
        fh.write(b"b\r\n")
    old = tmp_path / "pfirewall.log.old"
    f.rename(old)
    f.write_bytes(b"c\r\n")
    assert log_export.read_rotated(old, pos) == "b\r\n"
    assert log_export.read_rotated(old, None) == ""
    assert log_export.read_rotated(tmp_path / "yok.old", pos) == ""
    _, new_pos = log_export.read_new(f, None)
    assert log_export.read_rotated(old, new_pos) == ""


def test_windows_unreadable_log_is_reported_not_raised(tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    mgr = demo_manager("windows")
    f = tmp_path / "pfirewall.log"
    f.write_text(PF_HEADER, encoding="utf-8")
    settings = pl.WindowsLogSettings(True, False, (str(f),) * 3)
    mgr.backend.log_settings = lambda: settings  # type: ignore[attr-defined]
    imp = ConnectionLogImporter(mgr, _logs(), windows_export_file=lambda: f)
    assert imp.status().auto and not imp.status().auto_installable

    def denied(*a: Any, **k: Any) -> Any:
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(Path, "open", denied)
    st = imp.status()
    assert st.auto and st.auto_installable
    res = imp.import_new()
    assert res.added == 0 and res.note


def test_windows_log_access_task(monkeypatch: pytest.MonkeyPatch) -> None:
    from batcave.backends import windows_task as wt
    from tests.test_boot_hooks import FakeScheduler, Obj

    class Trigger(Obj):
        def __init__(self) -> None:
            super().__init__()
            self.Repetition = Obj()

    class Triggers(Obj):
        def Create(self, kind: int) -> Any:  # noqa: N802
            t = Trigger()
            t.kind = kind  # type: ignore[attr-defined]
            self.items.append(t)
            return t

    sched = FakeScheduler()
    base = sched.NewTask

    def new_task(flags: int) -> Any:
        td = base(flags)
        td.Triggers = Triggers()
        return td

    sched.NewTask = new_task  # type: ignore[method-assign]
    log = "C:\\ProgramData\\Batcave\\firewall-log\\pfirewall.log"
    wt.install_log_access(sched, "C:\\Windows\\System32\\icacls.exe", log)
    td, _, user, _ = sched.folders[wt.TASK_FOLDER].tasks[wt.LOG_TASK_NAME]
    assert user == "SYSTEM" and td.Settings.Hidden
    kinds = [t.kind for t in td.Triggers.items]
    assert kinds == [wt.TASK_TRIGGER_BOOT, wt.TASK_TRIGGER_TIME]
    assert td.Triggers.items[1].Repetition.Interval == "PT1M"
    args = [a.Arguments for a in td.Actions.items]
    assert args == [f'"{log}" /grant *S-1-5-32-545:R /Q', f'"{log}.old" /grant *S-1-5-32-545:R /Q']
    assert all(a.Path.endswith("icacls.exe") for a in td.Actions.items)
    with pytest.raises(wt.TaskSchedulerError):
        wt.log_access_arguments('x" /grant Everyone:F')
    assert wt.uninstall_log_access(sched) is True
    assert wt.uninstall_log_access(sched) is False
