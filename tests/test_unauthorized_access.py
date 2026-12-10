"""Phase 9: yetkisiz erişim ve yetki sınırları.

Batcave'in yapamaması gerekenler: sistem kurallarını değiştirmek, kendi tablosu/grubu
dışına yazmak, izin listesi dışında yetkili işlem çalıştırmak, yetkisiz kullanıcının
GUI'den doğrudan firewall'a yazması. Hepsi sahte çalıştırıcılarla, gerçek sisteme
dokunmadan test edilir.
"""

from __future__ import annotations

from typing import Any

import pytest

from batcave import helper
from batcave.backends import nft
from batcave.backends import windows_com as w
from batcave.backends.linux import LinuxFirewallBackend
from batcave.core.errors import PrivilegeError, RuleNotFoundError, ValidationError
from batcave.core.platform_info import OSFamily, detect_platform
from batcave.gui.demo import demo_manager
from batcave.models.firewall import Action, Direction, FirewallRule
from batcave.services.elevation import ElevationService, build_request
from tests.test_windows_com import FakeComRule, FakePolicy, system_rule


@pytest.mark.parametrize("op", sorted(helper.OPERATIONS))
def test_every_helper_op_rejects_garbage_params(op: str,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    """Her yetkili işlem bilinmeyen/yanlış türde parametreyi reddeder; hiçbiri çökmez."""
    monkeypatch.setattr(helper, "_require", lambda family: None)
    monkeypatch.setattr(helper, "_nft", lambda: (_ for _ in ()).throw(
        AssertionError("doğrulamadan önce firewall'a erişildi")))
    res = helper.dispatch(op, {"bilinmeyen": "$(id)"})
    assert res["ok"] is False and res["kind"] in ("ValidationError", "BatcaveError"), res


@pytest.mark.parametrize("op", [
    "linux.flush_ruleset", "linux.exec", "windows.disable_firewall", "windows.set_policy",
    "../linux.add_rule", "linux.add_rule ", "", "LINUX.ADD_RULE"])
def test_non_whitelisted_operations_refused(op: str) -> None:
    res = helper.dispatch(op, {})
    assert res["ok"] is False and res["kind"] == "PrivilegeError"
    with pytest.raises(PrivilegeError):
        build_request(op)


def test_no_operation_can_disable_firewall_or_open_all_traffic() -> None:
    """İzin listesinde firewall'u kapatan veya politikayı değiştiren işlem yok."""
    forbidden = ("disable", "policy", "flush", "reset", "default", "import")
    assert not [op for op in helper.OPERATIONS if any(f in op for f in forbidden)]


@pytest.mark.parametrize("cmd", [
    {"add": {"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "expr": []}}},
    {"delete": {"table": {"family": "ip", "name": "filter"}}},
    {"flush": {"ruleset": None}},
    {"flush": {"table": {"family": "inet", "name": "batcave"}}},
    {"add": {"table": {"family": "ip", "name": "batcave"}}},
    {"replace": {"chain": {"family": "inet", "table": "other", "name": "input"}}},
    {"add": {"rule": {"family": "inet", "table": "batcave"}}, "delete": {}},
    {"add": {"set": {"family": "inet", "table": "batcave", "name": "x"}}},
])
def test_nft_never_writes_outside_own_table(cmd: dict[str, Any]) -> None:
    with pytest.raises(nft.NftError):
        nft._assert_own_table_only([cmd])


def test_nft_cannot_remove_or_update_system_rule() -> None:
    items = [{"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "handle": 3,
                       "comment": "batcave:0123456789ab:taklit", "expr": [{"drop": None}]}}]

    class Runner:
        def list_ruleset(self) -> list[Any]:
            return items

        def apply(self, cmds: list[Any]) -> None:
            raise AssertionError("uygulanmamalıydı")

    with pytest.raises(ValidationError):
        nft.remove_rule(Runner(), "0123456789ab")      # type: ignore[arg-type]
    rule = FirewallRule("x", Direction.INBOUND, Action.ALLOW)
    with pytest.raises(ValidationError):
        nft.update_rule(Runner(), "0123456789ab", rule)  # type: ignore[arg-type]


def test_windows_system_rules_cannot_be_changed() -> None:
    sys_rule = system_rule()
    lookalike = FakeComRule(Name="Sahte [bcv:0123456789ab]", Grouping="Başka grup")
    policy = FakePolicy([sys_rule, lookalike])
    with pytest.raises(RuleNotFoundError):
        w.remove_rule(policy, "0123456789ab")
    with pytest.raises(RuleNotFoundError):
        w.update_rule(policy, "0123456789ab", FirewallRule("x", Direction.INBOUND, Action.BLOCK))
    assert w.remove_all_managed(policy) == 0
    assert len(list(policy.Rules)) == 2


def test_manager_refuses_system_rule_ids() -> None:
    mgr = demo_manager("linux")
    system = next(r for r in mgr.backend.list_rules() if not r.managed)
    before = mgr.backend.list_rules()
    with pytest.raises((RuleNotFoundError, ValidationError)):
        mgr.rules.remove(system.id or system.name)
    assert mgr.backend.list_rules() == before


def test_unprivileged_backend_cannot_write_without_executor() -> None:
    backend = LinuxFirewallBackend(lambda: None, executor=None)
    with pytest.raises(PrivilegeError):
        backend.add_rule(FirewallRule("x", Direction.INBOUND, Action.ALLOW))


def test_cancelled_privilege_prompt_changes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Kullanıcı parola istemini iptal ederse hata gösterilir; kayıt ve geçmiş değişmez."""
    from batcave.app import build_manager
    from batcave.services import elevation as el

    def runner(argv: list[str], **kw: Any) -> Any:
        return type("P", (), {"returncode": el.PKEXEC_DISMISSED, "stdout": "",
                              "stderr": ""})()

    service = ElevationService(OSFamily.LINUX, runner=runner, which=lambda n: "/usr/bin/pkexec")
    monkeypatch.setattr("batcave.app.ElevationService", lambda family: service)
    monkeypatch.setattr("batcave.app.current_privilege",
                        lambda family: __import__("batcave.core.privileges",
                                                  fromlist=["x"]).PrivilegeLevel.STANDARD)
    mgr = build_manager(detect_platform("linux"))
    with pytest.raises(PrivilegeError, match="iptal"):
        mgr.rules.add(FirewallRule("x", Direction.INBOUND, Action.ALLOW))
    assert mgr.rules.store.all() == [] and mgr.rules.history.list() == []


def test_gui_cannot_edit_or_delete_system_rules(qtbot: Any) -> None:
    from batcave.gui.data.rules import ManagerRulesProvider
    from batcave.gui.pages.firewall_rules import FirewallRulesPage

    mgr = demo_manager("linux")
    page = FirewallRulesPage(ManagerRulesProvider(mgr, requires_prompt=False))
    qtbot.addWidget(page)
    page.refresh()
    qtbot.waitUntil(lambda: bool(page._rules), timeout=3000)
    system = next(r for r in page._rules if not r.managed)
    page.table.select_key(page._key(system))
    assert not page.delete_button.isEnabled()
    assert not page.toggle_button.isEnabled()
    before = mgr.backend.list_rules()
    page.delete_selected()
    page.toggle_selected()
    assert getattr(page, "last_confirm", None) is None
    assert mgr.backend.list_rules() == before
