import pytest

from batcave.core.errors import ValidationError
from batcave.core.validation import (
    normalize_address,
    normalize_ports,
    parse_ports,
    validate_name,
    validate_rule,
    validate_rule_id,
)
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol


@pytest.mark.parametrize(("raw", "expected"), [
    ("", ""), ("80", "80"), (" 80 , 443 ", "80,443"), ("1000-2000", "1000-2000"),
    ("22,8000-8080", "22,8000-8080"), ("65535", "65535"), ("5-5", "5"),
])
def test_ports_valid(raw: str, expected: str) -> None:
    assert normalize_ports(raw) == expected


@pytest.mark.parametrize("raw", [
    "0", "65536", "abc", "80;rm -rf /", "80 443", "2000-1000", "-1", "1-", ",", "80,,81",
    ",".join(str(p) for p in range(1, 20)),
])
def test_ports_invalid(raw: str) -> None:
    with pytest.raises(ValidationError):
        parse_ports(raw)


@pytest.mark.parametrize(("raw", "expected"), [
    ("", ""), ("any", ""), ("10.0.0.1", "10.0.0.1"), ("10.0.0.0/8", "10.0.0.0/8"),
    ("192.168.1.5/32", "192.168.1.5"), ("2001:db8::/32", "2001:db8::/32"), ("::1", "::1"),
])
def test_address_valid(raw: str, expected: str) -> None:
    assert normalize_address(raw) == expected


@pytest.mark.parametrize("raw", [
    "10.0.0.1/8", "300.1.1.1", "10.0.0.0/33", "example.com", "1.2.3.4; nft flush ruleset",
    "10.0.0.1,10.0.0.2",
])
def test_address_invalid(raw: str) -> None:
    with pytest.raises(ValidationError):
        normalize_address(raw)


@pytest.mark.parametrize("name", ["", "   ", "a" * 49, "kötü\"isim", "x;y", "a\nb", "$(id)"])
def test_name_invalid(name: str) -> None:
    with pytest.raises(ValidationError):
        validate_name(name)


def test_name_unicode_ok() -> None:
    assert validate_name("  Şirket ağı-1.0 ") == "Şirket ağı-1.0"


@pytest.mark.parametrize("rid", ["", "ABCDEFABCDEF", "abc", "abcdefabcdef0", "../../etc/x"])
def test_rule_id_invalid(rid: str) -> None:
    with pytest.raises(ValidationError):
        validate_rule_id(rid)


def _rule(**kw: object) -> FirewallRule:
    base: dict = {"name": "T", "direction": Direction.INBOUND, "action": Action.ALLOW}
    base.update(kw)
    return FirewallRule(**base)


def test_rule_ports_require_protocol() -> None:
    with pytest.raises(ValidationError):
        validate_rule(_rule(remote_ports="53"))
    assert validate_rule(_rule(protocol=Protocol.UDP, remote_ports="53")).remote_ports == "53"


def test_rule_mixed_ip_versions_rejected() -> None:
    with pytest.raises(ValidationError):
        validate_rule(_rule(source="10.0.0.1", destination="::1"))


@pytest.mark.parametrize("path", ["curl", "relative/app.exe", "/bin/x\x00y"])
def test_rule_program_path_must_be_absolute(path: str) -> None:
    with pytest.raises(ValidationError):
        validate_rule(_rule(program_path=path))


def test_rule_other_enums_rejected() -> None:
    for kw in ({"direction": Direction.OTHER}, {"action": Action.OTHER},
               {"protocol": Protocol.OTHER}):
        with pytest.raises(ValidationError):
            validate_rule(_rule(**kw))


def test_rule_from_dict_rejects_bad_types() -> None:
    good = _rule().to_dict()
    for bad in ({"direction": "sideways"}, {"enabled": "yes"}, {"name": 5}, {"id": 7}):
        with pytest.raises(ValidationError):
            FirewallRule.from_dict({**good, **bad})
    assert FirewallRule.from_dict(good).to_dict() == good
