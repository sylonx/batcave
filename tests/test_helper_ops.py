from typing import Any

import pytest

from batcave import helper
from batcave.core import errors
from batcave.core.platform_info import detect_platform
from batcave.services.elevation import ElevationResult
from batcave.services.executor import LocalExecutor, unwrap


@pytest.fixture
def on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(helper, "detect_platform", lambda: detect_platform("win32"))


@pytest.fixture
def on_linux(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(helper, "detect_platform", lambda: detect_platform("linux"))


def test_unknown_operation() -> None:
    r = helper.dispatch("linux.flush_ruleset", {})
    assert not r["ok"] and r["kind"] == "PrivilegeError"


def test_linux_op_refused_on_windows(on_windows: None) -> None:
    r = helper.dispatch("linux.snapshot", {})
    assert not r["ok"] and r["kind"] == "UnsupportedPlatformError"


def test_windows_op_refused_on_linux(on_linux: None) -> None:
    r = helper.dispatch("windows.remove_all", {})
    assert r["kind"] == "UnsupportedPlatformError"


@pytest.mark.parametrize(("op", "params"), [
    ("linux.remove_rule", {}),
    ("linux.remove_rule", {"id": "abcdefabcdef", "extra": 1}),
    ("linux.remove_rule", {"id": "../../x"}),
    ("linux.add_rule", {"rule": "not a dict"}),
    ("linux.add_rule", {"rule": {"name": "x", "direction": "in", "action": "allow"}}),
    ("linux.snapshot", {"anything": 1}),
])
def test_param_validation(on_linux: None, op: str, params: dict) -> None:
    r = helper.dispatch(op, params)
    assert not r["ok"] and r["kind"] == "ValidationError", r


def test_linux_add_uses_generated_id(on_linux: None, monkeypatch: pytest.MonkeyPatch) -> None:
    applied: list[Any] = []

    class FakeRunner:
        def list_ruleset(self) -> list:
            return []

        def apply(self, cmds: list) -> None:
            applied.append(cmds)

    monkeypatch.setattr(helper, "_nft", lambda: FakeRunner())
    r = helper.dispatch("linux.add_rule", {"rule": {
        "name": "x", "direction": "inbound", "action": "block", "id": "ffffffffffff"}})
    assert r["ok"]
    rid = r["result"]["id"]
    assert rid != "ffffffffffff" and len(rid) == 12
    assert applied[0][-1]["add"]["rule"]["comment"] == f"batcave:{rid}:x"


def _own_rule_item(rule_id: str) -> dict:
    return {"rule": {"family": "inet", "table": "batcave", "chain": "input", "handle": 7,
                     "comment": f"batcave:{rule_id}:x", "expr": []}}


def test_linux_add_can_reuse_id_once(on_linux: None, monkeypatch: pytest.MonkeyPatch) -> None:
    """Devre dışı bırakılıp saklanan kural aynı kimlikle geri eklenir; çakışma reddedilir."""
    existing: list[Any] = []
    applied: list[Any] = []

    class FakeRunner:
        def list_ruleset(self) -> list:
            return list(existing)

        def apply(self, cmds: list) -> None:
            applied.append(cmds)

    monkeypatch.setattr(helper, "_nft", lambda: FakeRunner())
    rule = {"name": "x", "direction": "inbound", "action": "block"}
    r = helper.dispatch("linux.add_rule", {"rule": rule, "id": "abcdefabcdef"})
    assert r["ok"] and r["result"]["id"] == "abcdefabcdef"
    assert applied[0][-1]["add"]["rule"]["comment"] == "batcave:abcdefabcdef:x"

    existing.append(_own_rule_item("abcdefabcdef"))
    r = helper.dispatch("linux.add_rule", {"rule": rule, "id": "abcdefabcdef"})
    assert not r["ok"] and r["kind"] == "ValidationError" and "kullanılıyor" in r["error"]

    for bad in ("../../etc", "ABCDEFABCDEF", 5):
        r = helper.dispatch("linux.add_rule", {"rule": rule, "id": bad})
        assert not r["ok"] and r["kind"] == "ValidationError"
    assert len(applied) == 1


def test_missing_rule_error_kind(on_linux: None, monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeRunner:
        def list_ruleset(self) -> list:
            return []

    monkeypatch.setattr(helper, "_nft", lambda: FakeRunner())
    r = helper.dispatch("linux.remove_rule", {"id": "abcdefabcdef"})
    assert not r["ok"] and r["kind"] == "RuleNotFoundError"
    with pytest.raises(errors.RuleNotFoundError):
        unwrap(ElevationResult(False, {}, r["error"], r["kind"]))


def test_unwrap_maps_error_kinds() -> None:
    with pytest.raises(errors.ValidationError):
        unwrap(ElevationResult(False, {}, "bad", "ValidationError"))
    with pytest.raises(errors.BatcaveError):
        unwrap(ElevationResult(False, {}, "bad", "SomethingElse"))
    assert unwrap(ElevationResult(True, {"a": 1})) == {"a": 1}


def test_local_executor_runs_ping() -> None:
    assert "privilege" in LocalExecutor()("ping", {})
