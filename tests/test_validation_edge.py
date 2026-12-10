"""Phase 9: IP ve port doğrulama uç durumları ve komut enjeksiyonu denemeleri."""

from __future__ import annotations

import pytest

from batcave.core.errors import ValidationError
from batcave.core.risk import risk_warning
from batcave.core.validation import (
    normalize_address,
    normalize_ports,
    validate_description,
    validate_name,
    validate_rule,
)
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol

INJECTION = ["22;rm -rf /", "22 && id", "$(id)", "`id`", "22|nc", "22\n23", "22'--",
             "../../etc/passwd", "22 OR 1=1"]


@pytest.mark.parametrize("value", [*INJECTION, "-1", "0", "65536", "1-", "-5", "5-1", "22,,23",
                                   "1e3", "0x16", "22.0", "٢٢"])
def test_bad_ports_rejected(value: str) -> None:
    with pytest.raises(ValidationError):
        normalize_ports(value)


@pytest.mark.parametrize(("value", "expected"), [
    ("22, 23", "22,23"), (" 80 ", "80"), ("1-65535", "1-65535"), ("080", "80"),
    ("443,8000-8080", "443,8000-8080"), ("", "")])
def test_ports_normalized(value: str, expected: str) -> None:
    assert normalize_ports(value) == expected


def test_too_many_port_items() -> None:
    with pytest.raises(ValidationError):
        normalize_ports(",".join(str(p) for p in range(1, 40)))


@pytest.mark.parametrize("value", [*INJECTION, "10.0.0.0/33", "::1/129", "1.2.3", "256.1.1.1",
                                   "10.0.0.1/8", "localhost", "example.com", "fe80::1%eth0",
                                   "10.0.0.1-10.0.0.9", "10.0.0.1,10.0.0.2", "/24"])
def test_bad_addresses_rejected(value: str) -> None:
    with pytest.raises(ValidationError):
        normalize_address(value)


@pytest.mark.parametrize(("value", "expected"), [
    (" 10.0.0.1 ", "10.0.0.1"), ("10.0.0.1/32", "10.0.0.1"), ("10.0.0.0/8", "10.0.0.0/8"),
    ("2001:db8::/32", "2001:db8::/32"), ("2001:DB8::1", "2001:db8::1"), ("*", ""),
    ("any", ""), ("0.0.0.0/0", "0.0.0.0/0")])
def test_addresses_normalized(value: str, expected: str) -> None:
    assert normalize_address(value) == expected


@pytest.mark.parametrize("value", [*INJECTION, "a:b", "a/b", 'a"b', "x" * 49, "   ", "\t"])
def test_bad_names_rejected(value: str) -> None:
    with pytest.raises(ValidationError):
        validate_name(value)


@pytest.mark.parametrize("value", ["İş kuralı", "Çalışan ağ", "web-80", "a_b.c"])
def test_turkish_names_ok(value: str) -> None:
    assert validate_name(value) == value


def test_description_control_chars_rejected() -> None:
    with pytest.raises(ValidationError):
        validate_description("satır\x00sonu")
    assert validate_description("Açıklama; $(id) metin olarak kalır") \
        == "Açıklama; $(id) metin olarak kalır"


def test_program_path_must_be_absolute_and_clean() -> None:
    base = {"name": "App", "direction": Direction.OUTBOUND, "action": Action.BLOCK}
    for bad in ["notepad.exe", "..\\x.exe", "C:\\a\x01b.exe", "x" * 1100]:
        with pytest.raises(ValidationError):
            validate_rule(FirewallRule(**base, program_path=bad))
    ok = validate_rule(FirewallRule(**base, program_path="C:\\Program Files\\A\\a.exe"))
    assert ok.program_path == "C:\\Program Files\\A\\a.exe"


def test_block_everything_via_zero_prefix_warns() -> None:
    rule = FirewallRule("Hepsi", Direction.INBOUND, Action.BLOCK, source="0.0.0.0/0")
    assert "TÜM gelen" in risk_warning(rule)
    narrow = FirewallRule("Dar", Direction.INBOUND, Action.BLOCK, source="203.0.113.0/24")
    assert risk_warning(narrow) == ""


@pytest.mark.parametrize(("ports", "proto", "warns"), [
    ("22", Protocol.TCP, True), ("20-30", Protocol.TCP, True), ("22", Protocol.UDP, False),
    ("3389", Protocol.UDP, True), ("80", Protocol.TCP, False), ("5985-5986", Protocol.TCP, True)])
def test_remote_access_ports(ports: str, proto: Protocol, warns: bool) -> None:
    rule = FirewallRule("r", Direction.INBOUND, Action.BLOCK, proto, local_ports=ports)
    assert bool(risk_warning(rule)) is warns
