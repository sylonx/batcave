"""Phase 8: güvenlik ve güvenilirlik.

* Değişiklikten önce tam sistem yedeği (geçici klasörde; gerçek /var/lib'e yazılmaz).
* Yedek alınamazsa değişiklik yapılmaz.
* Batcave kurallarının geçmişi ve geri yüklenmesi (yalnızca kendi kuralları).
* Windows'ta toplu değiştirmenin rollback'i (sahte COM).
* Yardımcı süreç sertleştirmesi (python -I, istek özeti).
"""

from __future__ import annotations

import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from batcave import helper
from batcave.backends import nft
from batcave.backends import system_backup as sb
from batcave.backends import windows_com as w
from batcave.core.errors import BatcaveError, ValidationError
from batcave.gui.demo import demo_manager
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol
from batcave.services.rule_store import RuleStore
from tests.test_windows_com import FakeComRule, FakePolicy, system_rule

RID = "0123456789ab"
RID2 = "fedcba987654"
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


def _rule(name: str = "SSH engelle", rid: str | None = None, **kw: Any) -> FirewallRule:
    base: dict[str, Any] = {"name": name, "direction": Direction.INBOUND,
                            "action": Action.BLOCK, "protocol": Protocol.TCP,
                            "local_ports": "2222", "id": rid}
    base.update(kw)
    return FirewallRule(**base)


# ---- sistem yedeği ---------------------------------------------------------------------


class TextRunner:
    """``nft`` yerine: kuralları okur, komutları kaydeder (gerçek sisteme dokunmaz)."""

    nft_path = "/usr/sbin/nft"

    def __init__(self, fail_text: bool = False) -> None:
        self.items: list[Any] = [
            {"table": {"family": "ip", "name": "filter"}},
            {"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "handle": 4,
                      "expr": [{"accept": None}]}},
        ]
        self.applied: list[list[Any]] = []
        self.fail_text = fail_text

    def list_ruleset_text(self) -> str:
        if self.fail_text:
            raise nft.NftError("okunamadı")
        return "table ip filter {\n}\n"

    def list_ruleset(self) -> list[Any]:
        return list(self.items)

    def apply(self, cmds: list[Any]) -> None:
        nft._assert_own_table_only(cmds)
        self.applied.append(cmds)


def test_linux_backup_file_is_private_and_restorable(tmp_path: Path) -> None:
    target = sb.backup_linux(TextRunner(), "add_rule", tmp_path / "b", now=NOW)
    text = target.read_text(encoding="utf-8")
    assert target.name == "20261210T120000Z-add_rule.nft"
    assert "flush ruleset\n" in text and "table ip filter" in text
    assert text.startswith("# Batcave firewall yedeği")
    if os.name == "posix":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
        assert stat.S_IMODE((tmp_path / "b").stat().st_mode) == 0o700


def test_backup_keeps_only_latest(tmp_path: Path) -> None:
    for i in range(sb.MAX_BACKUPS + 5):
        sb.backup_linux(TextRunner(), "op", tmp_path, now=NOW + timedelta(seconds=i))
    (tmp_path / "notlarim.txt").write_text("kullanıcı dosyası", encoding="utf-8")
    files = sb.list_backups(tmp_path)
    assert len(files) == sb.MAX_BACKUPS
    assert files[0].name.startswith("20261210T120024Z")      # en yeni duruyor
    assert (tmp_path / "notlarim.txt").exists()              # başka dosyaya dokunulmaz


def test_backup_same_second_does_not_overwrite(tmp_path: Path) -> None:
    a = sb.backup_linux(TextRunner(), "op", tmp_path, now=NOW)
    b = sb.backup_linux(TextRunner(), "op", tmp_path, now=NOW)
    assert a != b and a.exists() and b.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX sembolik bağlantı")
def test_backup_refuses_symlinked_dir(tmp_path: Path) -> None:
    real = tmp_path / "gercek"
    real.mkdir()
    link = tmp_path / "baglanti"
    link.symlink_to(real)
    with pytest.raises(sb.BackupError):
        sb.backup_linux(TextRunner(), "op", link)


def test_windows_backup_uses_fixed_netsh_argv(tmp_path: Path) -> None:
    seen: list[list[str]] = []

    def run(argv: list[str], **kw: Any) -> Any:
        seen.append(argv)
        assert kw["shell"] is False
        Path(argv[-1]).write_text("wfw")
        return type("R", (), {"returncode": 0, "stdout": "Tamam.", "stderr": ""})()

    out = sb.backup_windows(r"C:\Windows\System32\netsh.exe", "add_rule", tmp_path, run, NOW)
    assert seen == [[r"C:\Windows\System32\netsh.exe", "advfirewall", "export", str(out)]]
    assert out.suffix == ".wfw"


def test_windows_backup_failure_raises(tmp_path: Path) -> None:
    def run(argv: list[str], **kw: Any) -> Any:
        return type("R", (), {"returncode": 1, "stdout": "Erişim engellendi", "stderr": ""})()

    with pytest.raises(sb.BackupError, match="Erişim engellendi"):
        sb.backup_windows("netsh.exe", "op", tmp_path, run, NOW)


@pytest.fixture
def real_linux_backup(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """conftest'teki sahte yedeği kaldırır; gerçek yedek kodu geçici klasöre yazar."""
    def backup(runner: Any, op: str) -> dict[str, Any]:
        return {"backup": str(sb.backup_linux(runner, op, tmp_path))}

    monkeypatch.setattr(helper, "_linux_backup", backup)
    monkeypatch.setattr(helper, "_require", lambda family: None)
    monkeypatch.setattr(helper, "_linux_after_write", lambda runner, hook=False: {})
    return tmp_path


def test_helper_backs_up_before_change(real_linux_backup: Path,
                                       monkeypatch: pytest.MonkeyPatch) -> None:
    runner = TextRunner()
    monkeypatch.setattr(helper, "_nft", lambda: runner)
    rule = {"name": "Test", "direction": "inbound", "action": "block"}
    res = helper.dispatch("linux.add_rule", {"rule": rule})
    assert res["ok"], res
    backup = Path(res["result"]["backup"])
    assert backup.parent == real_linux_backup and backup.exists()
    assert len(runner.applied) == 1


def test_helper_does_not_change_anything_without_backup(real_linux_backup: Path,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    runner = TextRunner(fail_text=True)
    monkeypatch.setattr(helper, "_nft", lambda: runner)
    rule = {"name": "Test", "direction": "inbound", "action": "block"}
    res = helper.dispatch("linux.add_rule", {"rule": rule})
    assert res["ok"] is False and res["kind"] == "BackupError"
    assert runner.applied == []                              # firewall'a hiç yazılmadı


def test_helper_validates_before_backup(real_linux_backup: Path,
                                        monkeypatch: pytest.MonkeyPatch) -> None:
    runner = TextRunner()
    monkeypatch.setattr(helper, "_nft", lambda: runner)
    res = helper.dispatch("linux.remove_rule", {"id": "../../etc"})
    assert res["ok"] is False
    assert sb.list_backups(real_linux_backup) == []          # geçersiz istekte yedek bile yok


def test_backup_dir_not_configurable_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Yetkili süreç ortam değişkeniyle başka bir klasöre yönlendirilemez."""
    monkeypatch.setenv("BATCAVE_BACKUP_DIR", "/tmp/kotu")
    import importlib

    module = importlib.reload(sb)
    assert module.LINUX_DIR == Path("/var/lib/batcave/backups")
    assert helper._BACKUP_DIR is None


# ---- nft: Batcave kurallarını toplu değiştirme --------------------------------------------


def _own(rid: str, chain: str = "input", handle: int = 10) -> dict[str, Any]:
    return {"rule": {"family": "inet", "table": "batcave", "chain": chain, "handle": handle,
                     "comment": f"batcave:{rid}:eski", "expr": [{"drop": None}]}}


def test_nft_replace_touches_only_own_table() -> None:
    runner = TextRunner()
    runner.items += [_own(RID, handle=10), _own(RID2, "output", 11)]
    count = nft.replace_own_rules(runner, [_rule(rid=RID), _rule("Giden", RID2,
                                                                 direction=Direction.OUTBOUND)])
    assert count == 2
    (cmds,) = runner.applied
    deletes = [c["delete"]["rule"]["handle"] for c in cmds if "delete" in c]
    assert sorted(deletes) == [10, 11]                       # sistem kuralı (handle 4) yok
    adds = [c["add"]["rule"]["comment"] for c in cmds if "rule" in c.get("add", {})]
    assert adds == [f"batcave:{RID}:SSH engelle", f"batcave:{RID2}:Giden"]


def test_nft_replace_rejects_bad_input() -> None:
    runner = TextRunner()
    with pytest.raises(ValidationError):
        nft.replace_own_rules(runner, [_rule(rid=RID), _rule("x", RID)])
    with pytest.raises(ValidationError):
        nft.replace_own_rules(runner, [_rule(rid=None)])
    with pytest.raises(ValidationError):
        nft.replace_own_rules(runner, [_rule(rid=RID, enabled=False)])
    assert runner.applied == []


def test_helper_replace_requires_valid_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = TextRunner()
    monkeypatch.setattr(helper, "_nft", lambda: runner)
    monkeypatch.setattr(helper, "_require", lambda family: None)
    bad = {"name": "x", "direction": "inbound", "action": "block", "id": "kotu id"}
    res = helper.dispatch("linux.replace_managed", {"rules": [bad]})
    assert res["ok"] is False and runner.applied == []


# ---- Windows: toplu değiştirme ve rollback ------------------------------------------------


def _managed_com(rid: str, name: str) -> FakeComRule:
    com = FakeComRule()
    w._apply_to_com(com, _rule(name), rid)
    return com


def test_windows_replace_keeps_system_rules() -> None:
    policy = FakePolicy([system_rule(), _managed_com(RID, "Eski")])
    count = w.replace_managed(policy, FakeComRule, [_rule("Yeni", RID2)])
    assert count == 1
    names = [r.Name for r in policy.Rules]
    assert "Core Networking - DNS (UDP-Out)" in names
    assert [w.managed_id(r) for r in policy.Rules if w.managed_id(r)] == [RID2]


def test_windows_replace_rolls_back_on_failure() -> None:
    policy = FakePolicy([system_rule(), _managed_com(RID, "Eski")])
    calls = {"n": 0}

    def factory() -> FakeComRule:
        calls["n"] += 1
        if calls["n"] == 2:                                 # ikinci yeni kural başarısız
            raise RuntimeError("COM hatası")
        return FakeComRule()

    with pytest.raises(RuntimeError, match="COM hatası"):
        w.replace_managed(policy, factory, [_rule("A", RID2), _rule("B", "aaaaaaaaaaaa")])
    managed = [(w.managed_id(r), w.rule_from_com(r).name) for r in policy.Rules
               if w.managed_id(r)]
    assert managed == [(RID, "Eski")]                       # önceki hal geri geldi
    assert any(r.Name.startswith("Core Networking") for r in policy.Rules)


def test_windows_update_reports_incomplete_rollback(monkeypatch: pytest.MonkeyPatch) -> None:
    com = _managed_com(RID, "Kural")
    policy = FakePolicy([com])
    monkeypatch.setattr(w, "_apply_to_com", lambda *a: (_ for _ in ()).throw(RuntimeError("x")))
    monkeypatch.setattr(w, "_restore", lambda c, b: ["Action"])
    with pytest.raises(w.WindowsFirewallError, match="geri alma da tamamlanamadı"):
        w.update_rule(policy, RID, _rule("Yeni"))


# ---- kural geçmişi ve geri yükleme ----------------------------------------------------------


def _manager(platform: str = "linux") -> Any:
    return demo_manager(platform)


def test_each_change_records_history_with_system_backup() -> None:
    mgr = _manager()
    rules = mgr.rules
    before = len(rules.history.list())
    mgr.backend.last_backup = ""
    res = rules.add(_rule("Geçmiş testi"))
    snaps = rules.history.list()
    assert len(snaps) == before + 1
    assert snaps[0].operation == "Kural eklendi: Geçmiş testi"
    assert res.id not in {s.id for s in rules.history.get(snaps[0].id).records}  # type: ignore[union-attr]


def test_failed_change_leaves_no_history() -> None:
    mgr = _manager()
    before = len(mgr.rules.history.list())
    with pytest.raises(BatcaveError):
        mgr.rules.remove("000000000000")
    assert len(mgr.rules.history.list()) == before


def test_restore_returns_to_state_before_change() -> None:
    mgr = _manager()
    rules = mgr.rules
    original = {s.id: s.rule.name for s in rules.store.all()}
    added = rules.add(_rule("Sonradan eklenen")).id
    victim = next(iter(original))
    rules.remove(victim)
    first = rules.history.list()[1]                          # "Kural eklendi" öncesi
    plan = rules.plan_restore(first.id)
    assert [r.id for r in plan.remove] == [added]
    assert [r.id for r in plan.add] == [victim]
    rules.apply_restore(plan)
    assert {s.id: s.rule.name for s in rules.store.all()} == original
    managed = {r.id for r in mgr.backend.list_rules() if r.managed}
    enabled = {s.id for s in rules.store.all() if s.rule.enabled}
    assert managed == enabled                                # firewall da aynı durumda
    assert rules.history.list()[0].operation.startswith("Geçmişten geri yüklendi")


def test_restore_of_identical_state_is_refused() -> None:
    mgr = _manager()
    rules = mgr.rules
    rules.add(_rule("Bir"))
    latest = rules.history.list()[0]
    rules.apply_restore(rules.plan_restore(latest.id))
    again = rules.plan_restore(rules.history.list()[0].id)  # geri yüklemeden önceki hal
    assert not again.empty
    current = rules.history.list()[0]
    rules.apply_restore(again)
    noop = rules.plan_restore(current.id)
    assert noop.empty
    with pytest.raises(ValidationError):
        rules.apply_restore(noop)


def test_restore_skips_temporary_rules_from_previous_boot() -> None:
    mgr = _manager()
    rules = mgr.rules
    rules._boot_time = lambda: 1000.0
    rules.add(_rule("Geçici", temporary=True))
    snap = rules.history.list()[0]
    rules.add(_rule("Sonraki"))
    after_add = rules.history.list()[0]
    rules._boot_time = lambda: 5000.0                        # yeniden başlatıldı
    plan = rules.plan_restore(after_add.id)
    assert [r.name for r in plan.skipped] == ["Geçici"]
    assert snap.id < after_add.id


def test_history_is_pruned() -> None:
    from batcave.services.rule_history import RuleHistory

    store = RuleStore.in_memory()
    hist = RuleHistory(store.db, keep=3)
    for i in range(5):
        hist.record(f"op{i}", [])
    assert [s.operation for s in hist.list()] == ["op4", "op3", "op2"]


# ---- arayüz ---------------------------------------------------------------------------------


def test_history_dialog_restores_after_confirmation(qtbot: Any) -> None:
    from batcave.gui.data.rules import ManagerRulesProvider
    from batcave.gui.pages.firewall_rules import FirewallRulesPage

    mgr = _manager()
    provider = ManagerRulesProvider(mgr, requires_prompt=False)
    page = FirewallRulesPage(provider)
    qtbot.addWidget(page)
    page.refresh()
    qtbot.waitUntil(lambda: bool(page._rules), timeout=3000)
    mgr.rules.add(_rule("Silinecek kural"))
    dlg = page.open_history()
    assert dlg is not None and dlg.table.rowCount() >= 1
    dlg.table.selectRow(0)
    confirm = dlg.confirm_selected()
    assert confirm is not None
    assert "Silinecek (1)" in confirm.details.text()
    assert "geri alınabilir" in confirm.details.text()
    confirm.accept()
    qtbot.waitUntil(lambda: not page._busy, timeout=3000)
    assert all(s.rule.name != "Silinecek kural" for s in mgr.rules.store.all())
    assert all(r.name != "Silinecek kural" for r in page._rules)


def test_history_dialog_warns_about_risky_rules(qtbot: Any) -> None:
    from batcave.gui.data.rules import ManagerRulesProvider
    from batcave.gui.pages.history_dialog import RuleHistoryDialog

    mgr = _manager()
    rid = mgr.rules.add(_rule("SSH kapat", local_ports="22")).id
    mgr.rules.remove(rid)
    dlg = RuleHistoryDialog(ManagerRulesProvider(mgr, requires_prompt=False))
    qtbot.addWidget(dlg)
    dlg.table.selectRow(0)                                   # silme öncesi: kural geri gelir
    confirm = dlg.confirm_selected()
    assert confirm is not None and "SSH" in confirm.details.text()


# ---- yardımcı süreç sertleştirmesi -------------------------------------------------------------


def test_helper_runs_python_isolated() -> None:
    from batcave.services.elevation import helper_base_command

    argv = helper_base_command()
    assert argv[1:] == ["-I", "-m", "batcave.helper"]


# ---- Phase 10: paketlenmiş sürümde yardımcı süreç konumu ------------------------------------


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX dosya sahipliği")
def test_frozen_linux_requires_root_owned_wrapper(monkeypatch: pytest.MonkeyPatch,
                                                  tmp_path: Path) -> None:
    from batcave.core.errors import PrivilegeError
    from batcave.services import elevation as el

    monkeypatch.setattr(el.sys, "frozen", True, raising=False)
    monkeypatch.setattr(el.sys, "platform", "linux")
    wrapper = tmp_path / "batcave-helper"
    wrapper.write_text("#!/bin/sh\n")
    monkeypatch.setattr(el, "LINUX_HELPER_WRAPPER", wrapper)
    # Dosya test kullanıcısına ait (root değil) -> yükseltme reddedilir.
    if os.geteuid() != 0:
        with pytest.raises(PrivilegeError, match="deb"):
            el.helper_base_command()
    monkeypatch.setattr(el, "trusted_system_file", lambda p: True)
    assert el.helper_base_command() == [str(wrapper)]
    monkeypatch.setattr(el, "trusted_system_file", lambda p: False)
    with pytest.raises(PrivilegeError):
        el.helper_base_command()


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX dosya sahipliği")
def test_trusted_system_file_rules(tmp_path: Path) -> None:
    from batcave.services.elevation import trusted_system_file

    f = tmp_path / "x"
    assert not trusted_system_file(f)                       # yok
    f.write_text("x")
    f.chmod(0o755)
    assert trusted_system_file(f) is (os.geteuid() == 0)    # yalnızca root'a aitse
    f.chmod(0o777)
    assert not trusted_system_file(f)                       # herkes yazabiliyor


def test_frozen_windows_requires_program_files(monkeypatch: pytest.MonkeyPatch) -> None:
    from batcave.core.errors import PrivilegeError
    from batcave.services import elevation as el

    env = {"ProgramFiles": "C:\\Program Files", "ProgramFiles(x86)": "C:\\Program Files (x86)"}
    ok = el.windows_protected_location
    assert ok(Path("C:\\Program Files\\Batcave\\Batcave.exe"), env)
    assert ok(Path("c:\\program files (x86)\\Batcave\\Batcave.exe"), env)
    assert not ok(Path("C:\\Program Files\\..\\Users\\Batcave.exe"), env)
    assert not ok(Path("C:\\Users\\a\\Downloads\\batcave\\Batcave.exe"), env)
    assert not ok(Path("C:\\Program Files Evil\\Batcave.exe"), env)

    monkeypatch.setattr(el.sys, "frozen", True, raising=False)
    monkeypatch.setattr(el.sys, "platform", "win32")
    monkeypatch.setattr(el, "windows_protected_location", lambda exe: False)
    with pytest.raises(PrivilegeError, match="Program Files"):
        el.helper_base_command()
    monkeypatch.setattr(el, "windows_protected_location", lambda exe: True)
    assert el.helper_base_command()[1:] == ["--batcave-helper"]
