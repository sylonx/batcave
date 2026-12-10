"""Phase 9: komut satırı aracı (sahte/demo backend; gerçek firewall'a dokunmaz)."""

from __future__ import annotations

from typing import Any

import pytest

from batcave import app, cli
from batcave.core.platform_info import detect_platform
from batcave.gui.demo import demo_manager


@pytest.fixture
def mgr(monkeypatch: pytest.MonkeyPatch) -> Any:
    manager = demo_manager("linux")
    monkeypatch.setattr(cli, "detect_platform", lambda: detect_platform("linux"))
    monkeypatch.setattr(app, "build_manager", lambda info, store=None: manager)
    monkeypatch.setattr(app, "open_rule_store", lambda info: manager.rules.store)
    return manager


def test_status_and_list(mgr: Any, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["status"]) == 0
    assert "Aktif: evet" in capsys.readouterr().out
    assert cli.main(["list", "--own"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines and all("batcave" in line for line in lines)


def test_add_with_yes_prints_id(mgr: Any, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(["--yes", "add", "--name", "CLI kuralı", "--direction", "inbound",
                   "--action", "allow", "--protocol", "tcp", "--local-ports", "8080"])
    out = capsys.readouterr().out.strip()
    assert rc == 0 and len(out) == 12
    assert mgr.rules.store.get(out).rule.name == "CLI kuralı"


def test_risky_rule_warns_and_decline_changes_nothing(
        mgr: Any, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    before = len(mgr.rules.store.all())
    monkeypatch.setattr("builtins.input", lambda prompt: "h")
    rc = cli.main(["add", "--name", "SSH kapat", "--direction", "inbound", "--action",
                   "block", "--protocol", "tcp", "--local-ports", "22"])
    err = capsys.readouterr().err
    assert rc == 1 and "UYARI" in err and "SSH (22)" in err
    assert len(mgr.rules.store.all()) == before


def test_invalid_input_is_reported_not_applied(mgr: Any,
                                               capsys: pytest.CaptureFixture[str]) -> None:
    before = len(mgr.rules.store.all())
    rc = cli.main(["--yes", "add", "--name", "x; rm -rf /", "--direction", "inbound",
                   "--action", "allow"])
    assert rc == 2 and "Hata:" in capsys.readouterr().err
    rc = cli.main(["--yes", "add", "--name", "Port", "--direction", "inbound", "--action",
                   "allow", "--protocol", "tcp", "--local-ports", "22;id"])
    assert rc == 2
    assert len(mgr.rules.store.all()) == before


def test_remove_unknown_rule_fails_cleanly(mgr: Any, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--yes", "remove", "000000000000"]) == 2
    assert "Hata:" in capsys.readouterr().err


def test_remove_all_requires_confirmation(mgr: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("builtins.input", lambda prompt: "")
    assert cli.main(["remove-all"]) == 1
    assert mgr.rules.store.all()
    assert cli.main(["--yes", "remove-all"]) == 0
    assert not mgr.rules.store.all()


def test_cli_output_survives_non_utf8_console(monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows: yönlendirilmiş çıktı cp1252; --help Türkçe harflerle çökmemeli."""
    import io
    import sys

    from batcave import cli

    raw = io.BytesIO()
    out = io.TextIOWrapper(raw, encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", out)
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    out.flush()
    assert "ı".encode() in raw.getvalue() or b"?" in raw.getvalue()
