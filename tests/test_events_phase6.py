"""Phase 6: olay kaydı, bağlantı günlükleri (ayrıştırma ve içe aktarma), olay sayfası.

Gerçek günlüklere, journald'a veya Windows ayarlarına dokunulmaz (sahte çalıştırıcılar).
"""

from __future__ import annotations

import csv
import json
import sqlite3
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from batcave import helper
from batcave.backends import linux_boot, nft
from batcave.backends import packet_log as pl
from batcave.core.errors import ValidationError
from batcave.gui.demo import demo_manager
from batcave.models.event import EventCategory, EventRecord
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol
from batcave.services.connection_log import CURSOR_KEY, ConnectionLogImporter
from batcave.services.database_manager import SCHEMA_VERSION, DatabaseManager
from batcave.services.log_manager import LogManager

RID = "0123456789ab"
KLINE = (f"BCV:{RID}:B IN=eth0 OUT= MAC=00:11 SRC=203.0.113.45 DST=192.168.1.24 LEN=60 "
         "TOS=0x00 TTL=52 ID=0 DF PROTO=TCP SPT=51544 DPT=22 WINDOW=64240 SYN URGP=0")


def _entry(msg: str = KLINE, ts: int = 1_765_360_800_000_000, cur: str = "s=1;i=2") -> Any:
    return pl.JournalEntry(ts, msg, cur)


def test_parse_nft_log_line() -> None:
    e = pl.parse_nft_log(_entry(), {RID: "SSH engelle"})
    assert e is not None
    assert (e.category, e.action, e.message) == (EventCategory.BLOCKED, "Engellendi",
                                                  "Gelen bağlantı engellendi")
    assert (e.source, e.destination, e.port, e.protocol, e.rule) == (
        "203.0.113.45", "192.168.1.24", 22, "TCP", "SSH engelle")
    assert e.time == datetime(2025, 12, 10, 10, 0, tzinfo=UTC)
    out = pl.parse_nft_log(_entry(KLINE.replace(":B IN=eth0 OUT=", ":A IN= OUT=eth0")), {})
    assert out is not None and out.category is EventCategory.ALLOWED
    assert out.message == "Giden bağlantıya izin verildi" and out.rule.endswith(RID)
    assert pl.parse_nft_log(_entry("IPTABLES DROP SRC=1.2.3.4"), {}) is None
    icmp = pl.parse_nft_log(_entry(f"BCV:{RID}:B IN=eth0 OUT= SRC=1.1.1.1 DST=2.2.2.2 "
                                   "PROTO=ICMP TYPE=8"), {})
    assert icmp is not None and icmp.port is None and icmp.protocol == "ICMP"


def test_parse_pfirewall_with_fields_header() -> None:
    lines = [
        "#Version: 1.5",
        "#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags "
        "tcpsyn tcpack tcpwin icmptype icmpcode info path pid",
        "",
        "2026-12-10 15:04:05 DROP TCP 203.0.113.45 192.168.1.24 51544 3389 52 S 1 0 64240 - - - "
        "RECEIVE 4",
        "2026-12-10 15:04:06 ALLOW UDP 192.168.1.24 1.1.1.1 50000 53 0 - - - - - - - SEND 1200",
        "2026-12-10 15:04:07 INFO-EVENTS-LOST - - - - - - - - - - - - 12 - -",
        "bozuk satır",
    ]
    events = pl.parse_pfirewall(lines)
    assert len(events) == 2
    drop, allow = events
    assert drop.category is EventCategory.BLOCKED and drop.message == "Gelen bağlantı engellendi"
    assert (drop.source, drop.destination, drop.port, drop.process) == (
        "203.0.113.45", "192.168.1.24", 3389, "PID 4")
    assert allow.category is EventCategory.ALLOWED and allow.message.startswith("Giden")
    assert drop.rule == "" and "kural adını yazmaz" in drop.detail
    assert drop.time.tzinfo is not None
    assert drop.fingerprint != allow.fingerprint


def test_parse_journal_json_handles_bytes_and_garbage() -> None:
    lines = [json.dumps({"MESSAGE": KLINE, "__REALTIME_TIMESTAMP": "100", "__CURSOR": "c1"}),
             json.dumps({"MESSAGE": list(b"BCV:\xff"), "__REALTIME_TIMESTAMP": "101",
                         "__CURSOR": "c2"}),
             "not json", json.dumps({"MESSAGE": "x"})]
    entries = pl.parse_journal_json("\n".join(lines))
    assert [e.cursor for e in entries] == ["c1", "c2"]
    assert entries[1].message.startswith("BCV:")


def test_journal_argv_is_fixed_and_cursor_validated() -> None:
    argv = pl.journal_argv("/usr/bin/journalctl", None, 1000)
    assert argv[:4] == ["/usr/bin/journalctl", "-k", "-o", "json"]
    assert "--since=@1000" in argv and "--grep=BCV:" in argv
    assert "--after-cursor=s=1;i=2" in pl.journal_argv("/usr/bin/journalctl", "s=1;i=2", 0)
    for bad in ("x; rm -rf /", "a b", "$(id)", "a" * 600):
        with pytest.raises(ValidationError):
            pl.journal_argv("/usr/bin/journalctl", bad, 0)


class FakeRun:
    def __init__(self, results: list[tuple[int, str, str]]) -> None:
        self.results = results
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **kw: Any) -> Any:
        assert "shell" not in kw
        self.calls.append(argv)
        rc, out, err = self.results.pop(0)
        return subprocess.CompletedProcess(argv, rc, out, err)


def test_read_journal_fallback_and_errors() -> None:
    line = json.dumps({"MESSAGE": KLINE, "__REALTIME_TIMESTAMP": "5", "__CURSOR": "c"})
    other = json.dumps({"MESSAGE": "usb 1-1: new device", "__REALTIME_TIMESTAMP": "6",
                        "__CURSOR": "d"})
    run = FakeRun([(1, "", "Compiled without pattern matching support"),
                   (0, f"{line}\n{other}\n", "")])
    entries = pl.read_journal(None, 0, runner=run, journalctl="/usr/bin/journalctl")
    assert [e.cursor for e in entries] == ["c"]
    assert "--grep=BCV:" not in run.calls[1]
    with pytest.raises(pl.PacketLogError, match="izin yok"):
        pl.read_journal(None, 0, runner=FakeRun([(2, "", "izin yok")]),
                        journalctl="/usr/bin/journalctl")


def test_can_read_kernel_log() -> None:
    assert pl.can_read_kernel_log(0, [])
    assert pl.can_read_kernel_log(1000, ["users", "adm"])
    assert pl.can_read_kernel_log(1000, ["systemd-journal"])
    assert not pl.can_read_kernel_log(1000, ["users", "audio"])


def test_windows_netsh_args_and_tail(tmp_path: Path) -> None:
    cmds = pl.netsh_logging_argv(r"C:\Windows\System32\netsh.exe", True, None)
    assert cmds == [[r"C:\Windows\System32\netsh.exe", "advfirewall", "set", "allprofiles",
                     "logging", "droppedconnections", "enable"]]
    assert len(pl.netsh_logging_argv("n", False, True)) == 2
    assert pl.netsh_path(lambda: r"C:\Windows\System32") == r"C:\Windows\System32\netsh.exe"
    f = tmp_path / "pfirewall.log"
    f.write_text("#Version: 1.5\n#Fields: date time action\n" +
                 "".join(f"2026-12-10 10:00:{i:02d} DROP\n" for i in range(50)))
    tail = pl.tail_lines(f, 5)
    assert tail[:2] == ["#Version: 1.5\n", "#Fields: date time action\n"] and len(tail) == 7
    assert pl.tail_lines(tmp_path / "yok.log", 5) == []
    with pytest.raises(ValidationError):
        pl.tail_lines(f, 0)


def test_helper_packet_log_params_are_validated() -> None:
    for params in ({"cursor": None}, {"cursor": 5, "since": 0}, {"cursor": None, "since": -1},
                   {"cursor": None, "since": True}, {"cursor": "a b", "since": 0}):
        res = helper.dispatch("linux.read_packet_log", params)
        assert res["ok"] is False
    with pytest.raises(ValidationError):
        helper._logging_flag({"x": "yes"}, "x")
    assert helper._logging_flag({"x": None}, "x") is None
    assert "linux.read_packet_log" in helper.OPERATIONS
    assert "windows.set_firewall_logging" in helper.OPERATIONS


def _as_listed(cmds: list[dict[str, Any]], start: int = 10) -> list[dict[str, Any]]:
    out = []
    for i, c in enumerate(cmds):
        obj = dict(c["add"]["rule"])
        obj["handle"] = start + i
        out.append({"rule": obj})
    return out


def test_nft_log_companion_rule() -> None:
    rule = FirewallRule("SSH", Direction.INBOUND, Action.BLOCK, Protocol.TCP, local_ports="22",
                        id=RID, log=True)
    cmds = nft.rule_commands(rule)
    assert len(cmds) == 2
    companion = cmds[0]["add"]["rule"]
    assert companion["comment"] == f"batcave-log:{RID}"
    keys = [next(iter(e)) for e in companion["expr"]]
    assert "accept" not in keys and "drop" not in keys
    assert keys[-2:] == ["limit", "log"]
    assert companion["expr"][-1]["log"]["prefix"] == f"BCV:{RID}:B "
    listed = _as_listed(cmds)
    assert [(r.name, r.log) for r in nft.own_rules(listed)] == [("SSH", True)]
    _, rules = nft.parse_ruleset(listed)
    assert len(rules) == 1 and rules[0].log
    assert nft.own_rule_handles(listed, RID) == [("input", 11), ("input", 10)]
    rule.log = False
    assert len(nft.rule_commands(rule)) == 1


def test_restore_document_keeps_log_companion_for_permanent_rules() -> None:
    perm = FirewallRule("P", Direction.INBOUND, Action.BLOCK, id=RID, log=True)
    temp = FirewallRule("T", Direction.INBOUND, Action.BLOCK, id="bbbbbbbbbbbb", log=True,
                        temporary=True)
    listed = _as_listed(nft.rule_commands(perm) + nft.rule_commands(temp))
    doc = linux_boot.restore_document(listed)["nftables"]
    comments = [c["add"]["rule"]["comment"] for c in doc if "rule" in c.get("add", {})]
    assert comments == [f"batcave-log:{RID}", f"batcave:{RID}:P"]


def test_windows_rejects_per_rule_logging_before_prompt() -> None:
    from batcave.backends.windows import WindowsFirewallBackend

    calls: list[str] = []
    backend = WindowsFirewallBackend(executor=lambda op, p: calls.append(op) or {"id": RID})
    with pytest.raises(ValidationError, match="kural bazında kayıt"):
        backend.add_rule(FirewallRule("x", Direction.INBOUND, Action.BLOCK, log=True))
    assert calls == []
    rt = FirewallRule.from_dict(FirewallRule("x", Direction.INBOUND, Action.BLOCK,
                                             log=True).to_dict())
    assert rt.log
    with pytest.raises(ValidationError):
        FirewallRule.from_dict({**rt.to_dict(), "log": "yes"})


def _logs() -> LogManager:
    db = DatabaseManager(":memory:")
    db.initialize()
    return LogManager(db)


def test_log_manager_fields_dedupe_and_meta() -> None:
    logs = _logs()
    e = pl.parse_nft_log(_entry(), {RID: "SSH"})
    assert e is not None
    assert logs.add([e, e]) == 1
    assert logs.add([e]) == 0
    logs.record(EventCategory.APPLICATION, "Uygulama engellendi", action="Engellendi",
                rule="app.exe")
    got = logs.recent()
    assert got[0].category is EventCategory.APPLICATION and got[0].rule == "app.exe"
    assert (got[1].source, got[1].port, got[1].protocol, got[1].rule) == (
        "203.0.113.45", 22, "TCP", "SSH")
    assert logs.get_meta("k") is None
    logs.set_meta("k", "1")
    logs.set_meta("k", "2")
    assert logs.get_meta("k") == "2"
    with pytest.raises(ValueError):
        logs.add([EventRecord(datetime(2026, 1, 1), EventCategory.SYSTEM, "naive")])


def test_migration_from_v2_keeps_old_events(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    from batcave.services import database_manager as dm

    conn.executescript(dm._MIGRATIONS[1])
    conn.executescript(dm._MIGRATIONS[2])
    conn.execute("PRAGMA user_version = 2")
    conn.execute("INSERT INTO events (ts, category, message) VALUES (?, ?, ?)",
                 ("2026-12-01T10:00:00+00:00", "rule_change", "eski olay"))
    conn.commit()
    conn.close()
    db = DatabaseManager(path)
    assert db.initialize() == SCHEMA_VERSION
    old = LogManager(db).recent()
    assert [(e.message, e.category, e.rule) for e in old] == [
        ("eski olay", EventCategory.RULE_CHANGE, "")]


class LinuxReader:
    def __init__(self, batches: list[list[Any]]) -> None:
        self.batches = batches
        self.calls: list[tuple[str | None, int, bool]] = []

    def __call__(self, cursor: str | None, since: int, privileged: bool) -> list[Any]:
        self.calls.append((cursor, since, privileged))
        return self.batches.pop(0)


def _linux_importer(readable: bool) -> tuple[ConnectionLogImporter, LogManager, LinuxReader]:
    mgr = demo_manager("linux")
    mgr.rules.store.save(FirewallRule("SSH engelle", Direction.INBOUND, Action.BLOCK,
                                      id=RID, managed=True, log=True))
    reader = LinuxReader([[_entry(cur="c1"), _entry(KLINE + " x", cur="c2")], []])
    mgr.backend.read_packet_log = reader  # type: ignore[attr-defined]
    logs = _logs()
    imp = ConnectionLogImporter(mgr, logs, clock=lambda: 1_000_000.0,
                                kernel_log_readable=lambda: readable)
    return imp, logs, reader


def test_linux_import_uses_cursor_and_rule_names() -> None:
    imp, logs, reader = _linux_importer(readable=True)
    st = imp.status()
    assert st.available and not st.needs_prompt and st.logging_enabled
    assert "1 Batcave kuralı" in st.summary
    res = imp.import_new()
    assert (res.read, res.added) == (2, 2)
    assert reader.calls[0] == (None, 1_000_000 - 7 * 24 * 3600, False)
    assert logs.get_meta(CURSOR_KEY) == "c2"
    assert {e.rule for e in logs.recent()} == {"SSH engelle"}
    imp.import_new()
    assert reader.calls[1][0] == "c2"


def test_linux_import_without_permission_needs_explicit_request() -> None:
    imp, _, reader = _linux_importer(readable=False)
    assert imp.status().needs_prompt
    res = imp.import_new(privileged=False)
    assert res.read == 0 and "yetki" in res.note and reader.calls == []
    imp.import_new(privileged=True)
    assert reader.calls[0][2] is True


def test_windows_import_and_logging_toggle() -> None:
    mgr = demo_manager("windows")
    lines = ["2026-12-10 15:04:05 DROP TCP 203.0.113.45 192.168.1.24 51544 3389 52 S 1 0 "
             "64240 - - - RECEIVE"]
    calls: list[tuple[str, object]] = []
    mgr.backend.read_firewall_log = lambda n: (calls.append(("read", n)), lines)[1]  # type: ignore[attr-defined]
    mgr.backend.set_firewall_logging = lambda d, a: calls.append(("set", (d, a)))  # type: ignore[attr-defined]
    logs = _logs()
    imp = ConnectionLogImporter(mgr, logs)
    st = imp.status()
    assert st.needs_prompt and st.can_toggle
    assert imp.import_new(privileged=False).read == 0 and calls == []
    res = imp.import_new(privileged=True)
    assert (res.read, res.added) == (1, 1)
    assert imp.import_new(privileged=True).added == 0
    imp.set_windows_logging(True, None)
    assert ("set", (True, None)) in calls
    assert logs.recent()[0].category is EventCategory.FIREWALL_STATUS


def _events_page(qtbot: Any, platform: str) -> Any:
    pytest.importorskip("PySide6")
    from batcave.gui.data.events import DemoEventsProvider
    from batcave.gui.pages.events import EventsPage

    provider = DemoEventsProvider(platform=platform)
    page = EventsPage(provider)
    qtbot.addWidget(page)
    page.refresh()
    qtbot.waitUntil(lambda: page.table.rowCount() > 0, timeout=3000)
    return page


def test_events_page_columns_and_six_categories(qtbot: Any) -> None:
    from batcave.gui.pages.events import COLUMNS

    assert COLUMNS == ("Zaman", "Kategori", "İşlem", "Kaynak IP", "Hedef IP", "Port",
                       "Protokol", "İlgili kural")
    page = _events_page(qtbot, "linux")
    assert len(page.chips.chips) == 7
    page.range.setCurrentIndex(3)
    page.search.setText("3389")
    assert page.visible_events() and all(e.port == 3389 for e in page.visible_events())
    page.search.setText("")
    page.chips.set_value(5)
    assert {e.kind for e in page.visible_events()} == {EventCategory.APPLICATION}


def test_linux_page_auto_imports_and_windows_needs_button(qtbot: Any, tmp_path: Path) -> None:
    linux = _events_page(qtbot, "linux")
    assert linux._log.imports >= 1 and linux.log_banner.isVisibleTo(linux)
    assert not linux.enable_log_button.isVisibleTo(linux)
    win = _events_page(qtbot, "windows")
    assert win._log.imports == 0
    assert win.enable_log_button.isVisibleTo(win)
    assert "kapalı" in win.log_banner.title.text()
    assert "yetki" in win.import_button.text()
    win._confirm_enable_log()
    assert "netsh" in win.last_confirm.details.text()
    win.last_confirm.accept()
    qtbot.waitUntil(lambda: win._log.logging_enabled, timeout=3000)
    before = len(win._events)
    win.import_log(privileged=True)
    qtbot.waitUntil(lambda: len(win._events) == before + 1, timeout=3000)
    out = tmp_path / "e.csv"
    win.range.setCurrentIndex(3)
    win.export_to(out)
    rows = list(csv.reader(out.read_text(encoding="utf-8-sig").splitlines()))
    assert rows[0][2] == "İşlem" and len(rows) == win.table.rowCount() + 1


def test_rule_dialog_log_toggle_per_platform(qtbot: Any) -> None:
    pytest.importorskip("PySide6")
    from batcave.gui.pages.rule_dialog import RuleDialog

    lin = RuleDialog(FirewallRule("a", Direction.INBOUND, Action.BLOCK, id=RID, managed=True,
                                  log=True), supports_logging=True)
    qtbot.addWidget(lin)
    assert lin.log.isEnabled() and lin.log.isChecked() and lin.current_rule().log
    win = RuleDialog(None, supports_logging=False, logging_note="Windows kural bazında yok")
    qtbot.addWidget(win)
    assert not win.log.isEnabled() and not win.current_rule().log
    assert win.log.isHidden() and not lin.log.isHidden()
    assert "Windows" in win.log_note.text()


def test_main_window_records_firewall_status_and_app_events(qtbot: Any) -> None:
    pytest.importorskip("PySide6")
    from batcave.gui.demo import demo_window
    from batcave.models.firewall import FirewallStatus

    w = demo_window("windows")
    qtbot.addWidget(w)
    w._on_firewall_status(FirewallStatus(active=True, summary=""))
    w._on_firewall_status(FirewallStatus(active=True, summary=""))
    w._on_firewall_status(FirewallStatus(active=False, summary=""))
    kinds = [(e.kind, e.title) for e in w.providers.events.events()[:2]]
    assert kinds[0] == (EventCategory.FIREWALL_STATUS, "Firewall pasif duruma geçti")
    assert kinds[1][0] is not EventCategory.FIREWALL_STATUS
    w._on_app_access_changed("Uygulama erişimi: a.exe → Engelli", "a.exe")
    top = w.providers.events.events()[0]
    assert top.kind is EventCategory.APPLICATION and top.action == "Erişim değiştirildi"


def test_remote_access_warning_understands_ranges_and_protocols() -> None:
    from batcave.gui.data.rules import risk_warning

    def rule(ports: str, proto: Protocol) -> FirewallRule:
        return FirewallRule("x", Direction.INBOUND, Action.BLOCK, proto, local_ports=ports)

    assert "SSH (22)" in risk_warning(rule("20-30", Protocol.TCP))
    assert risk_warning(rule("22", Protocol.UDP)) == ""
    assert "RDP (3389)" in risk_warning(rule("3389", Protocol.UDP))
    assert risk_warning(rule("80,443", Protocol.TCP)) == ""


def test_auto_import_failure_is_shown_once(qtbot: Any) -> None:
    from batcave.gui.demo import demo_window

    w = demo_window("linux")
    qtbot.addWidget(w)
    w.log_timer.stop()

    class Broken:
        def auto_ready(self) -> bool:
            return True

        def import_new(self, privileged: bool = False) -> Any:
            raise OSError("okunamadı")

    w.providers.events.connection_log = Broken()  # type: ignore[attr-defined]
    before = len(w.notifications.items)
    for _ in range(2):
        w.import_connection_log()
        qtbot.waitUntil(lambda: not w._log_busy, timeout=3000)
    assert len(w.notifications.items) == before + 1
    assert w.notifications.items[0].message == "okunamadı"


def test_broken_auto_read_offers_repair_button(qtbot: Any) -> None:
    from batcave.i18n import tr
    from batcave.services.connection_log import LogSourceStatus

    page = _events_page(qtbot, "windows")
    page._show_log_status(LogSourceStatus(True, False, True, True, "x", auto=True,
                                          auto_installable=True))
    assert page.auto_button.isVisibleTo(page)
    assert page.auto_button.text() == tr("Otomatik okumayı onar")
    assert not page.import_button.isVisibleTo(page)
    page._show_log_status(LogSourceStatus(True, False, True, True, "x", auto=True,
                                          auto_installable=False))
    assert not page.auto_button.isVisibleTo(page)
    page._show_log_status(LogSourceStatus(True, True, True, True, "x", auto=False,
                                          auto_installable=True))
    assert page.auto_button.text() == tr("Otomatik okumayı kur")
