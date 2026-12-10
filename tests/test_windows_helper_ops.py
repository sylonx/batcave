"""Phase 9: Windows yetkili işlemleri (yardımcı süreç) sahte COM ile, her işletim sisteminde.

Gerçek Windows Firewall'a dokunulmaz. Her yazma işleminden önce yedek alındığı ve
sistem kurallarının korunduğu doğrulanır."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from batcave import helper
from batcave.backends import windows_com as w
from batcave.core.platform_info import detect_platform
from tests.test_windows_com import FakeComRule, FakePolicy, system_rule

RULE = {"name": "Uzak masaüstü", "direction": "inbound", "action": "allow",
        "protocol": "tcp", "local_ports": "3389", "source": "192.168.1.0/24"}


@pytest.fixture
def policy(monkeypatch: pytest.MonkeyPatch) -> FakePolicy:
    pol = FakePolicy([system_rule()])

    @contextmanager
    def session() -> Iterator[tuple[FakePolicy, type[FakeComRule]]]:
        yield pol, FakeComRule

    monkeypatch.setattr(helper, "detect_platform", lambda: detect_platform("win32"))
    monkeypatch.setattr(w, "com_session", session)
    return pol


def _managed(pol: FakePolicy) -> list[str]:
    return [rid for r in pol.Rules if (rid := w.managed_id(r))]


def test_add_update_remove_cycle(policy: FakePolicy, _no_real_system_backup: list[str]) -> None:
    res = helper.dispatch("windows.add_rule", {"rule": RULE})
    assert res["ok"], res
    rid = res["result"]["id"]
    assert res["result"]["backup"].startswith("/test/backup")
    assert _managed(policy) == [rid]

    changed = dict(RULE, local_ports="3390")
    res = helper.dispatch("windows.update_rule", {"id": rid, "rule": changed})
    assert res["ok"], res
    assert next(r for r in policy.Rules if w.managed_id(r) == rid).LocalPorts == "3390"

    assert helper.dispatch("windows.remove_rule", {"id": rid})["ok"]
    assert _managed(policy) == []
    assert _no_real_system_backup == ["add_rule", "update_rule", "remove_rule"]
    assert any(r.Name.startswith("Core Networking") for r in policy.Rules)


def test_batch_and_replace(policy: FakePolicy) -> None:
    res = helper.dispatch("windows.apply_batch", {"add": [RULE, dict(RULE, name="İkinci")],
                                                  "remove": []})
    assert res["ok"], res
    first, second = res["result"]["ids"]
    target = [dict(RULE, name="Geri yüklenen", id=first)]
    res = helper.dispatch("windows.replace_managed", {"rules": target})
    assert res["ok"], res
    assert _managed(policy) == [first]
    assert helper.dispatch("windows.remove_all", {})["result"]["removed"] == 1
    assert [r.Name for r in policy.Rules] == ["Core Networking - DNS (UDP-Out)"]


def test_batch_limits_enforced(policy: FakePolicy) -> None:
    too_many = [RULE] * (helper.MAX_BATCH + 1)
    res = helper.dispatch("windows.apply_batch", {"add": too_many, "remove": []})
    assert res["ok"] is False and res["kind"] == "ValidationError"
    res = helper.dispatch("windows.apply_batch", {"add": [], "remove": ["kotu"]})
    assert res["ok"] is False
    assert _managed(policy) == []


def test_unknown_rule_reported(policy: FakePolicy) -> None:
    res = helper.dispatch("windows.remove_rule", {"id": "0123456789ab"})
    assert res["ok"] is False and res["kind"] == "RuleNotFoundError"


def test_backup_failure_blocks_windows_change(policy: FakePolicy,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    from batcave.backends.system_backup import BackupError

    def fail(op: str) -> Any:
        raise BackupError("netsh export başarısız")

    monkeypatch.setattr(helper, "_windows_backup", fail)
    res = helper.dispatch("windows.add_rule", {"rule": RULE})
    assert res["ok"] is False and "netsh" in res["error"]
    assert _managed(policy) == []
