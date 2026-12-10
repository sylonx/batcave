"""RuleManager + RuleStore (ürün Phase 3). Gerçek firewall'a dokunmaz: bellek içi backend."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from batcave.backends.linux import LinuxFirewallBackend
from batcave.backends.windows import WindowsFirewallBackend
from batcave.core.errors import RuleNotFoundError, ValidationError
from batcave.gui.demo import DemoBackend
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol, WriteResult
from batcave.services.database_manager import SCHEMA_VERSION, DatabaseManager
from batcave.services.rule_manager import (
    EXTRA_CREATED,
    EXTRA_MISSING,
    EXTRA_STORED,
    RuleManager,
)
from batcave.services.rule_store import RuleStore

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


class Recording(DemoBackend):
    """Çağrıları kaydeden bellek içi backend; örnek kural yok."""

    def __init__(self, linux: bool) -> None:
        super().__init__(LinuxFirewallBackend(lambda: None) if linux
                         else WindowsFirewallBackend())
        self._rules = []
        self.calls: list[str] = []

    def add_rule(self, rule: FirewallRule, reuse_id: str | None = None,
                 boot_hook: bool = False) -> WriteResult:
        self.calls.append(("add" if reuse_id is None else f"add:{reuse_id}")
                          + (":hook" if boot_hook else ""))
        return super().add_rule(rule, reuse_id, boot_hook)

    def update_rule(self, rule_id: str, rule: FirewallRule,
                    boot_hook: bool = False) -> WriteResult:
        self.calls.append("update" + (":hook" if boot_hook else ""))
        return super().update_rule(rule_id, rule, boot_hook)

    def remove_rule(self, rule_id: str) -> None:
        self.calls.append("remove")
        super().remove_rule(rule_id)

    def in_firewall(self) -> list[str]:
        return [r.id for r in self._rules if r.id]


class Boot:
    """Sahte sistem açılış zamanı: ``reboot()`` yeniden başlatmayı taklit eder."""

    def __init__(self) -> None:
        self.t = 1_000.0

    def __call__(self) -> float:
        return self.t

    def reboot(self) -> None:
        self.t += 3_600


def _mgr(linux: bool, boot: Boot | None = None,
         hook_installed: bool = True) -> tuple[RuleManager, Recording]:
    backend = Recording(linux)
    backend.boot_hook = hook_installed
    mgr = RuleManager(backend, RuleStore.in_memory(), clock=lambda: NOW,
                      boot_time=boot or Boot())
    return mgr, backend


def _rule(**kw: object) -> FirewallRule:
    base = dict(name="SSH engelle", direction=Direction.INBOUND, action=Action.BLOCK,
                protocol=Protocol.TCP, local_ports="22", source="203.0.113.0/24")
    base.update(kw)
    return FirewallRule(**base)  # type: ignore[arg-type]


def test_store_survives_reopen(tmp_path: object) -> None:
    db = DatabaseManager(tmp_path / "b.db")  # type: ignore[operator]
    assert db.initialize() == SCHEMA_VERSION
    store = RuleStore(db)
    rule = _rule(id="abcdefabcdef", description="Türkçe açıklama ğüşiöç", temporary=True)
    store.save(rule, boot_time=1234.5, now=NOW)
    again = RuleStore(DatabaseManager(tmp_path / "b.db")).get("abcdefabcdef")  # type: ignore[operator]
    assert again is not None
    assert again.rule.description == "Türkçe açıklama ğüşiöç" and again.rule.temporary
    assert again.created_at == NOW and again.boot_time == 1234.5
    store.save(rule, now=NOW + timedelta(minutes=5))
    s = store.get("abcdefabcdef")
    assert s is not None and s.created_at == NOW and s.updated_at > NOW


def test_linux_disable_removes_from_firewall_and_keeps_definition() -> None:
    mgr, fw = _mgr(linux=True)
    rid = mgr.add(_rule()).id
    assert fw.in_firewall() == [rid]

    mgr.set_enabled(rid, False)
    assert fw.in_firewall() == []          # gerçekten kaldırıldı, görüntü değil
    listed = [r for r in mgr.list_rules() if r.id == rid]
    assert len(listed) == 1 and not listed[0].enabled
    assert listed[0].extra[EXTRA_STORED] == "1"
    assert listed[0].local_ports == "22"   # tanım korunur

    mgr.set_enabled(rid, True)
    assert fw.in_firewall() == [rid]       # aynı kimlikle geri eklendi
    assert fw.calls == ["add", "remove", f"add:{rid}"]
    assert EXTRA_STORED not in next(r for r in mgr.list_rules() if r.id == rid).extra


def test_linux_disabled_rule_edit_and_delete_need_no_privilege() -> None:
    mgr, fw = _mgr(linux=True)
    rid = mgr.add(_rule(enabled=False)).id
    mgr.update(rid, _rule(enabled=False, name="Yeni ad"))
    mgr.remove(rid)
    assert fw.calls == []                   # firewall'a hiç gidilmedi
    assert mgr.store.get(rid) is None


def test_invalid_disabled_rule_is_still_validated() -> None:
    mgr, _ = _mgr(linux=True)
    with pytest.raises(ValidationError):
        mgr.add(_rule(enabled=False, source="999.1.1.1"))
    assert mgr.store.all() == []


def test_windows_uses_native_disable() -> None:
    mgr, fw = _mgr(linux=False)
    rid = mgr.add(_rule()).id
    mgr.set_enabled(rid, False)
    assert fw.in_firewall() == [rid] and fw.calls == ["add", "update"]
    listed = next(r for r in mgr.list_rules() if r.id == rid)
    assert not listed.enabled and EXTRA_STORED not in listed.extra


def test_merge_adopts_unknown_and_flags_missing_rules() -> None:
    mgr, fw = _mgr(linux=True)
    adopted = fw.add_rule(_rule(name="CLI ile eklenmiş")).id
    missing = mgr.add(_rule(name="Dışarıdan silinecek")).id
    fw.remove_rule(missing)                 # ör. nft flush ya da yeniden başlatma
    rules = {r.id: r for r in mgr.list_rules()}
    assert mgr.store.get(adopted) is not None and EXTRA_CREATED in rules[adopted].extra
    assert rules[missing].extra[EXTRA_MISSING] == "1"

    mgr.restore(missing)
    assert missing in fw.in_firewall()
    assert EXTRA_MISSING not in {r.id: r for r in mgr.list_rules()}[missing].extra


def test_remove_missing_rule_cleans_store() -> None:
    mgr, fw = _mgr(linux=False)
    rid = mgr.add(_rule()).id
    fw.remove_rule(rid)
    mgr.remove(rid)
    assert mgr.store.get(rid) is None
    with pytest.raises(RuleNotFoundError):
        mgr.remove("abcdefabcdef")          # hiç bilinmeyen kural: hata yutulmaz


def test_temporary_rule_dropped_after_reboot_permanent_flagged() -> None:
    boot = Boot()
    mgr, fw = _mgr(linux=True, boot=boot)
    temp = mgr.add(_rule(name="Geçici", temporary=True)).id
    perm = mgr.add(_rule(name="Kalıcı")).id
    # Aynı oturumda dışarıdan silinen geçici kural "firewall'da yok" olarak gösterilir.
    fw.remove_rule(temp)
    assert {r.id: r for r in mgr.list_rules()}[temp].extra[EXTRA_MISSING] == "1"
    # Yeniden başlatma: nftables tablosu boşalır.
    boot.reboot()
    fw.remove_rule(perm)
    rules = {r.id: r for r in mgr.list_rules()}
    assert temp not in rules and mgr.store.get(temp) is None     # beklenen: sessizce düşer
    assert rules[perm].extra[EXTRA_MISSING] == "1"               # beklenmeyen: işaretlenir


def test_boot_hook_requested_only_when_needed() -> None:
    mgr, fw = _mgr(linux=True, hook_installed=False)
    res = mgr.add(_rule(temporary=True))
    assert fw.calls == ["add"] and res.boot_hook == "absent"      # geçici: servis gerekmez
    res = mgr.add(_rule())
    assert fw.calls[-1] == "add:hook" and res.boot_hook == "installed"
    mgr.add(_rule(name="İkinci kalıcı"))
    assert fw.calls[-1] == "add"                                 # artık kurulu

    win, wfw = _mgr(linux=False, hook_installed=False)
    win.add(_rule())
    assert wfw.calls == ["add"]                                   # Windows: kalıcı doğal
    rid = win.add(_rule(temporary=True)).id
    assert wfw.calls[-1] == "add:hook"
    listed = next(r for r in win.list_rules() if r.id == rid)
    assert listed.temporary


def test_remove_all_clears_store() -> None:
    mgr, fw = _mgr(linux=True)
    mgr.add(_rule())
    mgr.add(_rule(enabled=False))
    mgr.remove_all_managed()
    assert mgr.store.all() == [] and fw.in_firewall() == []
