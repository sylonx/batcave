"""GERÇEK Windows üzerinde SALT-OKUNUR testler.

Hiçbir kural eklenmez, değiştirilmez veya silinmez; yönetici yetkisi gerekmez.
Yalnızca açıkça istenirse çalışır:

    set BATCAVE_WINDOWS_REAL_TEST=1
    .venv\\Scripts\\pytest -m windows_real tests\\windows_real

Amaç: sahte COM ile yazılan kodun gerçek HNetCfg.FwPolicy2 nesnesinde de doğru
okuduğunu doğrulamak (CI'da windows-latest üzerinde de çalışır).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.windows_real,
    pytest.mark.skipif(sys.platform != "win32" or
                       os.environ.get("BATCAVE_WINDOWS_REAL_TEST") != "1",
                       reason="Yalnızca Windows'ta BATCAVE_WINDOWS_REAL_TEST=1 ile çalışır"),
]


def _fingerprint() -> list[tuple[str, bool]]:
    from batcave.backends import windows_com as w

    with w.com_session() as (policy, _):
        return sorted((str(r.Name), bool(r.Enabled)) for r in policy.Rules)


def test_status_reads_all_profiles() -> None:
    from batcave.backends import windows_com as w

    with w.com_session() as (policy, _):
        status = w.read_status(policy)
    assert {p.name for p in status.profiles} == {"Etki alanı", "Özel", "Ortak"}
    assert any(p.active for p in status.profiles)


def test_every_real_rule_parses_without_change() -> None:
    from batcave.backends import windows_com as w
    from batcave.gui.data.rules import rule_row

    before = _fingerprint()
    with w.com_session() as (policy, _):
        status, rules = w.snapshot(policy)
    assert rules, "Windows'ta hiç firewall kuralı okunamadı"
    for rule in rules:
        row = rule_row(rule)                                 # arayüz satırı oluşturulabilmeli
        assert len(row) == 8 and row[0] == rule.name
        if rule.managed:
            assert rule.id is not None and len(rule.id) == 12
    assert status.total_rule_count == len(rules)
    assert _fingerprint() == before                          # hiçbir şey değişmedi


def test_backend_capabilities_and_availability() -> None:
    from batcave.backends.windows import WindowsFirewallBackend

    backend = WindowsFirewallBackend()
    assert backend.check_availability().available


def test_system_tools_resolved_from_system_dir() -> None:
    from batcave.backends import packet_log as pl
    from batcave.backends.windows_task import powershell_path

    assert Path(pl.netsh_path()).is_file()
    assert Path(powershell_path()).is_file()


def test_firewall_log_settings_readable() -> None:
    from batcave.backends import packet_log as pl

    settings = pl.windows_log_settings()
    assert isinstance(settings.files, tuple)                 # okunabildi (yetki istemeden)


def test_privilege_detection_and_paths() -> None:
    from batcave.core.paths import default_paths
    from batcave.core.platform_info import OSFamily, detect_platform
    from batcave.core.privileges import current_privilege

    info = detect_platform()
    assert info.family is OSFamily.WINDOWS
    current_privilege(info.family)
    paths = default_paths(info.family)
    assert "Batcave" in str(paths.config_dir)
