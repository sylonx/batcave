"""nftables JSON uretimi/ayristirmasi. Gerçek nft calistirilmaz."""

import json
import subprocess
from typing import Any

import pytest

from batcave.backends import nft
from batcave.core.errors import ValidationError
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol

RID = "0123456789ab"


def _rule(**kw: Any) -> FirewallRule:
    base: dict = {"name": "T", "direction": Direction.INBOUND, "action": Action.BLOCK, "id": RID}
    base.update(kw)
    return FirewallRule(**base)


def test_expr_inbound_tcp_ports_and_cidr() -> None:
    expr = nft.rule_expr(_rule(protocol=Protocol.TCP, local_ports="22,1000-2000",
                               remote_ports="5000", source="10.0.0.0/8"))
    assert expr[0]["match"]["left"] == {"payload": {"protocol": "ip", "field": "saddr"}}
    assert expr[0]["match"]["right"] == {"prefix": {"addr": "10.0.0.0", "len": 8}}
    # gelen: yerel port = dport, uzak port = sport
    assert expr[1]["match"]["left"]["payload"] == {"protocol": "tcp", "field": "dport"}
    assert expr[1]["match"]["right"] == {"set": [22, {"range": [1000, 2000]}]}
    assert expr[2]["match"]["left"]["payload"] == {"protocol": "tcp", "field": "sport"}
    assert expr[-1] == {"drop": None}


def test_expr_outbound_udp_ipv6_no_ports() -> None:
    expr = nft.rule_expr(_rule(direction=Direction.OUTBOUND, action=Action.ALLOW,
                               protocol=Protocol.UDP, destination="2001:db8::1"))
    assert expr[0]["match"]["left"]["payload"] == {"protocol": "ip6", "field": "daddr"}
    assert expr[1]["match"] == {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "udp"}
    assert expr[-1] == {"accept": None}


def test_expr_rejects_program_path() -> None:
    with pytest.raises(ValidationError):
        nft.rule_expr(_rule(program_path="/usr/bin/curl"))


def test_add_command_targets_own_table_and_chain() -> None:
    cmd = nft.add_rule_command(_rule(direction=Direction.OUTBOUND))["add"]["rule"]
    assert (cmd["family"], cmd["table"], cmd["chain"]) == ("inet", "batcave", "output")
    assert cmd["comment"] == f"batcave:{RID}:T"


def test_setup_uses_accept_policy() -> None:
    chains = [c["add"]["chain"] for c in nft.setup_commands() if "chain" in c["add"]]
    assert {c["hook"] for c in chains} == {"input", "output"}
    assert all(c["policy"] == "accept" for c in chains)


@pytest.mark.parametrize("cmd", [
    {"flush": {"ruleset": None}},
    {"delete": {"table": {"family": "inet", "name": "filter"}}},
    {"add": {"rule": {"family": "ip", "table": "batcave", "chain": "input", "expr": []}}},
    {"add": {"rule": {"family": "inet", "table": "firewalld", "chain": "x", "expr": []}}},
    {"add": {"set": {"family": "inet", "table": "batcave", "name": "s"}}},
    {"add": {"rule": {}}, "delete": {"rule": {}}},
])
def test_apply_refuses_anything_outside_own_table(cmd: dict) -> None:
    calls: list = []
    runner = nft.NftRunner("/usr/sbin/nft", runner=lambda *a, **k: calls.append(a))
    with pytest.raises(nft.NftError):
        runner.apply([cmd])
    assert calls == []


def test_runner_uses_argv_and_json_stdin() -> None:
    seen: list[tuple[list[str], dict]] = []

    def fake(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        seen.append((argv, kw))
        return subprocess.CompletedProcess(argv, 0, "", "")

    nft.NftRunner("/usr/sbin/nft", runner=fake).apply(nft.setup_commands())
    argv, kw = seen[0]
    assert argv == ["/usr/sbin/nft", "-j", "-f", "-"]
    assert kw["shell"] is False
    assert "nftables" in json.loads(kw["input"])


def test_runner_raises_on_failure() -> None:
    def fake(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 1, "", "Error: Operation not permitted")

    with pytest.raises(nft.NftError, match="not permitted"):
        nft.NftRunner("nft", runner=fake).list_ruleset()


# Gercek bir sistemden (iptables-nft + Batcave) alinmis bicimde ornek ruleset
RULESET = [
    {"metainfo": {"version": "1.1.3", "json_schema_version": 1}},
    {"table": {"family": "ip", "name": "filter", "handle": 1}},
    {"chain": {"family": "ip", "table": "filter", "name": "INPUT", "handle": 1,
               "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
    {"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "handle": 4, "expr": [
        {"match": {"op": "in", "left": {"ct": {"key": "state"}},
                   "right": ["established", "related"]}},
        {"counter": {"packets": 10, "bytes": 999}}, {"accept": None}]}},
    {"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "handle": 5, "expr": [
        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                   "right": 22}}, {"jump": {"target": "SSH"}}]}},
    {"table": {"family": "inet", "name": "batcave", "handle": 2}},
    {"chain": {"family": "inet", "table": "batcave", "name": "input", "handle": 1,
               "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
    {"rule": {"family": "inet", "table": "batcave", "chain": "input", "handle": 7,
              "comment": f"batcave:{RID}:SSH engelle", "expr": [
                  {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                             "right": {"prefix": {"addr": "10.0.0.0", "len": 8}}}},
                  {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                             "right": {"set": [22, {"range": [1000, 2000]}]}}},
                  {"counter": {"packets": 0, "bytes": 0}}, {"drop": None}]}},
]


def test_parse_ruleset_separates_own_and_system_rules() -> None:
    status, rules = nft.parse_ruleset(RULESET)
    assert status.active
    assert status.managed_rule_count == 1 and status.total_rule_count == 3
    assert status.details["batcave_table"] == "var"
    own = [r for r in rules if r.managed][0]
    assert own.to_dict() | {"extra": {}} == _rule(
        name="SSH engelle", protocol=Protocol.TCP, local_ports="22,1000-2000",
        source="10.0.0.0/8", managed=True).to_dict()
    system = [r for r in rules if not r.managed]
    assert system[0].action is Action.ALLOW and system[0].direction is Direction.INBOUND
    assert "ct state established,related" in system[0].description
    assert system[1].action is Action.OTHER and "jump SSH" in system[1].description


def test_parse_roundtrip_matches_builder() -> None:
    """Uretilen ifade geri okununca aynı kuralı vermeli."""
    original = _rule(direction=Direction.OUTBOUND, action=Action.ALLOW, protocol=Protocol.UDP,
                     local_ports="5353", remote_ports="53", source="192.168.0.0/16",
                     destination="8.8.8.8")
    obj = nft.add_rule_command(original)["add"]["rule"] | {"handle": 3}
    back = nft.parse_own_rule(obj)
    assert back is not None
    assert back.to_dict() | {"extra": {}} == original.to_dict() | {"managed": True}


def test_find_own_rule_ignores_lookalikes() -> None:
    fake = [{"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "handle": 9,
                      "comment": f"batcave:{RID}:x"}}]
    with pytest.raises(ValidationError):
        nft.find_own_rule(fake, RID)
    assert nft.find_own_rule(RULESET, RID) == ("input", 7)


def test_empty_ruleset_status() -> None:
    status, rules = nft.parse_ruleset([])
    assert not status.active and rules == []
