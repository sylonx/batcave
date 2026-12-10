"""Windows COM islemleri sahte COM nesneleriyle test edilir."""

from typing import Any

import pytest

from batcave.backends import windows_com as w
from batcave.core.errors import ValidationError
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol

RID = "0123456789ab"


class FakeComRule:
    def __init__(self, **kw: Any) -> None:
        self.Name = ""
        self.Description = ""
        self.Grouping = ""
        self.Direction = w.DIR_IN
        self.Action = w.ACTION_ALLOW
        self.Protocol = w.PROTO_ANY
        self.LocalPorts = ""
        self.RemotePorts = ""
        self.LocalAddresses = "*"
        self.RemoteAddresses = "*"
        self.ApplicationName = None
        self.Enabled = True
        self.Profiles = w.PROFILE_ALL
        self.__dict__.update(kw)

    def __setattr__(self, key: str, value: Any) -> None:
        # Gercek COM gibi: protokol TCP/UDP degilken port atamak hata verir
        if key in ("LocalPorts", "RemotePorts") and value not in ("", "*") \
                and self.__dict__.get("Protocol") not in (w.PROTO_TCP, w.PROTO_UDP):
            raise RuntimeError("COM error: ports need TCP/UDP")
        object.__setattr__(self, key, value)


class FakeRules:
    def __init__(self, rules: list[FakeComRule]) -> None:
        self.items = rules

    def __iter__(self) -> Any:
        return iter(list(self.items))

    def Add(self, r: FakeComRule) -> None:  # noqa: N802
        self.items.append(r)

    def Remove(self, name: str) -> None:  # noqa: N802 - gercek API: ada gore ilk eslesmeyi siler
        for r in self.items:
            if r.Name == name:
                self.items.remove(r)
                return


class FakePolicy:
    def __init__(self, rules: list[FakeComRule]) -> None:
        self.Rules = FakeRules(rules)
        self.CurrentProfileTypes = w.PROFILE_PRIVATE
        self.enabled = {1: True, 2: True, 4: False}

    def FirewallEnabled(self, bit: int) -> bool:  # noqa: N802
        return self.enabled[bit]

    def DefaultInboundAction(self, bit: int) -> int:  # noqa: N802
        return w.ACTION_BLOCK

    def DefaultOutboundAction(self, bit: int) -> int:  # noqa: N802
        return w.ACTION_ALLOW


def system_rule() -> FakeComRule:
    return FakeComRule(Name="Core Networking - DNS (UDP-Out)", Grouping="@FirewallAPI.dll,-25000",
                       Direction=w.DIR_OUT, Protocol=w.PROTO_UDP, RemotePorts="53",
                       LocalAddresses="*", RemoteAddresses="LocalSubnet")


def _rule(**kw: Any) -> FirewallRule:
    base: dict = {"name": "Engelle", "direction": Direction.INBOUND, "action": Action.BLOCK}
    base.update(kw)
    return FirewallRule(**base)


def test_status_reports_profiles_without_changing_them() -> None:
    p = FakePolicy([])
    st = w.read_status(p)
    assert st.active  # aktif profil (Private) acik
    names = {pr.name: pr for pr in st.profiles}
    assert names["Özel"].active and not names["Ortak"].enabled
    assert names["Etki alanı"].default_inbound is Action.BLOCK


def test_status_inactive_when_active_profile_disabled() -> None:
    p = FakePolicy([])
    p.CurrentProfileTypes = w.PROFILE_PUBLIC
    assert not w.read_status(p).active


def test_add_rule_tags_and_maps_addresses() -> None:
    p = FakePolicy([system_rule()])
    w.add_rule(p, FakeComRule, _rule(protocol=Protocol.TCP, local_ports="3389",
                                     source="203.0.113.0/24"), RID)
    added = p.Rules.items[-1]
    assert added.Grouping == "Batcave" and added.Name == f"Engelle [bcv:{RID}]"
    assert added.RemoteAddresses == "203.0.113.0/24"  # gelen: kaynak = uzak
    assert added.LocalAddresses == "*"
    assert added.Protocol == w.PROTO_TCP and added.LocalPorts == "3389"
    assert added.Action == w.ACTION_BLOCK


def test_list_rules_marks_ownership() -> None:
    p = FakePolicy([system_rule()])
    w.add_rule(p, FakeComRule, _rule(direction=Direction.OUTBOUND, destination="10.0.0.0/8",
                                     description="açıklama"), RID)
    p.Rules.items[-1].RemoteAddresses = "10.0.0.0/255.0.0.0"  # Windows bu bicimde dondurur
    status, rules = w.snapshot(p)
    sys_r, own = rules
    assert not sys_r.managed and sys_r.destination == "LocalSubnet"
    assert own.managed and own.id == RID and own.name == "Engelle"
    assert own.destination == "10.0.0.0/8" and own.description == "açıklama"
    assert status.managed_rule_count == 1 and status.total_rule_count == 2


def test_rule_with_tag_but_wrong_group_is_not_managed() -> None:
    fake = FakeComRule(Name=f"Taklit [bcv:{RID}]", Grouping="Başka")
    assert w.managed_id(fake) is None
    with pytest.raises(ValidationError):
        w.remove_rule(FakePolicy([fake]), RID)


def test_update_rolls_back_on_com_error() -> None:
    p = FakePolicy([])
    w.add_rule(p, FakeComRule, _rule(protocol=Protocol.TCP, local_ports="80"), RID)
    com = p.Rules.items[0]
    before = dict(com.__dict__)

    def boom(*_: Any) -> None:
        raise RuntimeError("COM failure")

    original = w._apply_to_com

    def failing(com_rule: Any, rule: FirewallRule, rid: str) -> None:
        com_rule.Name = "yarım kaldı"
        boom()

    w._apply_to_com = failing  # type: ignore[assignment]
    try:
        with pytest.raises(RuntimeError):
            w.update_rule(p, RID, _rule(name="Yeni"))
    finally:
        w._apply_to_com = original  # type: ignore[assignment]
    assert com.__dict__ == before


def test_update_changes_protocol_in_correct_order() -> None:
    p = FakePolicy([])
    w.add_rule(p, FakeComRule, _rule(), RID)
    w.update_rule(p, RID, _rule(name="Web", protocol=Protocol.TCP, local_ports="443",
                                action=Action.ALLOW))
    com = p.Rules.items[0]
    assert com.Name == f"Web [bcv:{RID}]" and com.LocalPorts == "443"
    assert com.Action == w.ACTION_ALLOW


def test_remove_refuses_when_name_collides() -> None:
    p = FakePolicy([])
    w.add_rule(p, FakeComRule, _rule(), RID)
    p.Rules.items.insert(0, FakeComRule(Name=f"Engelle [bcv:{RID}]", Grouping="Sistem"))
    with pytest.raises(w.WindowsFirewallError):
        w.remove_rule(p, RID)
    assert len(p.Rules.items) == 2


def test_remove_all_only_touches_managed() -> None:
    p = FakePolicy([system_rule()])
    w.add_rule(p, FakeComRule, _rule(), RID)
    w.add_rule(p, FakeComRule, _rule(name="İki"), "ba9876543210")
    assert w.remove_all_managed(p) == 2
    assert [r.Name for r in p.Rules.items] == [system_rule().Name]


def test_add_duplicate_id_rejected() -> None:
    p = FakePolicy([])
    w.add_rule(p, FakeComRule, _rule(), RID)
    with pytest.raises(w.WindowsFirewallError):
        w.add_rule(p, FakeComRule, _rule(), RID)


def test_temporary_rule_is_tagged_and_read_back() -> None:
    """Phase 3: geçici kural adı "[bcv:<id>:t]" ile biter; açılış görevi bunu siler."""
    p = FakePolicy([system_rule()])
    w.add_rule(p, FakeComRule, _rule(temporary=True), RID)
    added = p.Rules.items[-1]
    assert added.Name == f"Engelle [bcv:{RID}:t]"
    own = [r for r in w.snapshot(p)[1] if r.managed]
    assert len(own) == 1 and own[0].temporary and own[0].name == "Engelle"
    w.update_rule(p, RID, _rule(temporary=False))
    assert p.Rules.items[-1].Name == f"Engelle [bcv:{RID}]"
    assert not w.snapshot(p)[1][-1].temporary
