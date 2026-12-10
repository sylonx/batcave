import pytest

from batcave.backends.factory import create_backend
from batcave.backends.linux import LinuxFirewallBackend
from batcave.backends.windows import WindowsFirewallBackend
from batcave.core.errors import (
    FeatureNotSupportedError,
    PrivilegeError,
    UnsupportedPlatformError,
    ValidationError,
)
from batcave.core.platform_info import OSFamily
from batcave.models.firewall import (
    Action,
    Capability,
    Direction,
    FirewallRule,
    Protocol,
    SupportLevel,
)


def test_factory_selects_backend() -> None:
    assert isinstance(create_backend(OSFamily.LINUX), LinuxFirewallBackend)
    assert isinstance(create_backend(OSFamily.WINDOWS), WindowsFirewallBackend)
    with pytest.raises(UnsupportedPlatformError):
        create_backend(OSFamily.UNSUPPORTED)


def test_linux_availability_without_nft() -> None:
    b = LinuxFirewallBackend(nft_locator=lambda: None)
    av = b.check_availability()
    assert not av.available
    assert "nft" in av.reason


def test_linux_availability_with_nft() -> None:
    b = LinuxFirewallBackend(nft_locator=lambda: "/usr/sbin/nft")
    assert b.check_availability().available


def test_linux_declares_app_filtering_unsupported() -> None:
    b = LinuxFirewallBackend(nft_locator=lambda: None)
    assert b.support_level(Capability.APPLICATION_FILTERING) is SupportLevel.UNSUPPORTED
    with pytest.raises(FeatureNotSupportedError):
        b.require(Capability.APPLICATION_FILTERING)
    b.require(Capability.PORT_FILTERING)  # desteklenen: hata yok


def test_windows_declares_app_filtering_supported() -> None:
    b = WindowsFirewallBackend()
    assert b.support_level(Capability.APPLICATION_FILTERING) is SupportLevel.SUPPORTED
    assert b.support_level(Capability.FIREWALL_PROFILES) is SupportLevel.SUPPORTED


def test_both_backends_cover_every_capability() -> None:
    for backend in (WindowsFirewallBackend(), LinuxFirewallBackend(lambda: None)):
        declared = {c.capability for c in backend.capabilities()}
        assert declared == set(Capability)


class RecordingExecutor:
    def __init__(self, response: dict | None = None) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.response = response or {"id": "abcdefabcdef", "removed": 2}

    def __call__(self, op: str, params: dict) -> dict:
        self.calls.append((op, params))
        return self.response


def _rule(**kw: object) -> FirewallRule:
    base: dict = {"name": "Test", "direction": Direction.INBOUND, "action": Action.BLOCK}
    base.update(kw)
    return FirewallRule(**base)


@pytest.mark.parametrize("cls", [LinuxFirewallBackend, WindowsFirewallBackend])
def test_add_rule_validates_before_asking_for_privileges(cls: type) -> None:
    ex = RecordingExecutor()
    b = cls(executor=ex)
    with pytest.raises(ValidationError):
        b.add_rule(_rule(source="999.1.1.1"))
    with pytest.raises(ValidationError):
        b.add_rule(_rule(local_ports="22"))  # port + protokol ANY
    assert ex.calls == []


def test_linux_rejects_program_rules_without_privilege_prompt() -> None:
    ex = RecordingExecutor()
    with pytest.raises(FeatureNotSupportedError):
        LinuxFirewallBackend(executor=ex).add_rule(_rule(program_path="/usr/bin/curl"))
    assert ex.calls == []


@pytest.mark.parametrize(("cls", "prefix"),
                         [(LinuxFirewallBackend, "linux"), (WindowsFirewallBackend, "windows")])
def test_write_operations_go_through_executor(cls: type, prefix: str) -> None:
    ex = RecordingExecutor()
    b = cls(executor=ex)
    res = b.add_rule(_rule(protocol=Protocol.TCP, local_ports=" 22 , 80-81", id="ffffffffffff"))
    assert res.id == "abcdefabcdef" and not res.boot_hook_failed
    op, params = ex.calls[0]
    assert op == f"{prefix}.add_rule"
    assert params["rule"]["local_ports"] == "22,80-81"   # normallestirilmis
    assert params["rule"]["id"] is None                  # kimligi yardimci surec uretir
    assert b.update_rule("abcdefabcdef", _rule()).id == "abcdefabcdef"
    b.add_rule(_rule(), reuse_id="abcdefabcdef", boot_hook=True)
    assert ex.calls[-1][1]["id"] == "abcdefabcdef" and ex.calls[-1][1]["boot_hook"] is True
    assert "boot_hook" not in ex.calls[0][1]           # istenmedikce gonderilmez
    del ex.calls[-1]
    b.remove_rule("abcdefabcdef")
    assert b.remove_all_managed() == 2
    assert [c[0] for c in ex.calls[1:]] == [
        f"{prefix}.update_rule", f"{prefix}.remove_rule", f"{prefix}.remove_all"
    ]


def test_backend_without_executor_raises() -> None:
    with pytest.raises(PrivilegeError):
        LinuxFirewallBackend(lambda: None).remove_rule("abcdefabcdef")


def test_linux_snapshot_deserializes() -> None:
    ex = RecordingExecutor({
        "status": {"active": True, "summary": "s", "profiles": [], "details": {"a": "b"},
                   "managed_rule_count": 1, "total_rule_count": 1},
        "rules": [_rule(id="abcdefabcdef", managed=True).to_dict()],
    })
    status, rules = LinuxFirewallBackend(executor=ex).snapshot()
    assert status.active and status.details == {"a": "b"}
    assert rules[0].managed and rules[0].id == "abcdefabcdef"
    assert ex.calls == [("linux.snapshot", {})]
