"""Phase 9: hata durumları. Hatalar yutulmaz; kullanıcıya anlaşılır mesajla ulaşır ve
yarım kalmış değişiklik bırakılmaz."""

from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path
from typing import Any

import pytest

from batcave.backends import nft
from batcave.backends import windows_com as w
from batcave.core.errors import BatcaveError
from batcave.core.logging_setup import configure_logging
from batcave.gui.demo import demo_manager
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol
from batcave.services.elevation import ElevationResult
from batcave.services.executor import unwrap
from tests.test_windows_com import FakeComRule, FakePolicy, system_rule


def _proc(code: int = 0, out: str = "", err: str = "") -> Any:
    return type("P", (), {"returncode": code, "stdout": out, "stderr": err})()


@pytest.mark.parametrize(("runner", "message"), [
    (lambda *a, **k: _proc(1, err="Error: Could not process rule: Permission denied"),
     "Permission denied"),
    (lambda *a, **k: _proc(0, out="{bozuk json"), "JSON"),
    (lambda *a, **k: _proc(0, out='["liste"]'), "beklenmeyen"),
    (lambda *a, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired("nft", 30)),
     "zaman aşımı"),
    (lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("nft")), "çalıştırılamadı"),
])
def test_nft_failures_become_readable_errors(runner: Any, message: str) -> None:
    with pytest.raises(nft.NftError, match=message):
        nft.NftRunner("/usr/sbin/nft", runner).list_ruleset()


def test_windows_add_failure_leaves_no_half_rule() -> None:
    class Broken(FakeComRule):
        def __setattr__(self, key: str, value: Any) -> None:
            if key == "LocalAddresses":
                raise RuntimeError("COM: geçersiz adres")
            super().__setattr__(key, value)

    policy = FakePolicy([system_rule()])
    with pytest.raises(RuntimeError):
        w.add_rule(policy, Broken, FirewallRule("x", Direction.INBOUND, Action.BLOCK),
                   "0123456789ab")
    assert [r.Name for r in policy.Rules] == ["Core Networking - DNS (UDP-Out)"]


def test_backend_error_is_logged_and_raised(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.ERROR), pytest.raises(BatcaveError, match="kötü"):
        unwrap(ElevationResult(False, {}, "kötü şey", "Bilinmeyen"), "linux.add_rule")
    assert "linux.add_rule" in caplog.text and "kötü şey" in caplog.text


def test_failed_write_does_not_change_store_or_history(monkeypatch: pytest.MonkeyPatch) -> None:
    mgr = demo_manager("linux")
    before = [s.id for s in mgr.rules.store.all()]
    history = len(mgr.rules.history.list())

    def fail(*a: Any, **k: Any) -> Any:
        raise BatcaveError("nft: işlem reddedildi")

    monkeypatch.setattr(mgr.backend, "add_rule", fail)
    with pytest.raises(BatcaveError):
        mgr.rules.add(FirewallRule("x", Direction.INBOUND, Action.ALLOW))
    assert [s.id for s in mgr.rules.store.all()] == before
    assert len(mgr.rules.history.list()) == history


def test_gui_shows_write_errors(qtbot: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from batcave.gui.data.rules import ManagerRulesProvider
    from batcave.gui.pages.firewall_rules import FirewallRulesPage
    from batcave.gui.themes import Status

    mgr = demo_manager("linux")
    provider = ManagerRulesProvider(mgr, requires_prompt=False)
    page = FirewallRulesPage(provider)
    qtbot.addWidget(page)
    page.refresh()
    qtbot.waitUntil(lambda: bool(page._rules), timeout=3000)
    monkeypatch.setattr(provider, "add", lambda rule: (_ for _ in ()).throw(
        BatcaveError("Yetki isteği iptal edildi")))
    seen: list[tuple[str, str, Any]] = []
    page.notify.connect(lambda t, m, s: seen.append((t, m, s)))
    page._apply(FirewallRule("Yeni", Direction.INBOUND, Action.ALLOW, Protocol.TCP,
                             local_ports="8080"), None)
    qtbot.waitUntil(lambda: bool(seen), timeout=3000)
    assert seen[0][1] == "Yetki isteği iptal edildi" and seen[0][2] is Status.DANGER
    assert all(r.name != "Yeni" for r in page._rules)
    assert page.add_button.isEnabled()                       # meşgul durumda kalmadı


def test_gui_load_error_shows_error_state(qtbot: Any) -> None:
    from batcave.gui.components.states import ViewState
    from batcave.gui.pages.firewall_rules import FirewallRulesPage

    class Failing:
        requires_prompt = False
        supports_disable = True
        disable_note = program_note = write_prompt_note = ""
        supports_program = True

        def load(self) -> Any:
            raise BatcaveError("nft okunamadı")

    page = FirewallRulesPage(Failing())  # type: ignore[arg-type]
    qtbot.addWidget(page)
    page.refresh()
    qtbot.waitUntil(lambda: page.view.state is ViewState.ERROR, timeout=3000)


def test_logging_writes_rotating_file(tmp_path: Path) -> None:
    log_file = tmp_path / "batcave.log"
    configure_logging(log_file)
    configure_logging(log_file)                              # tekrar: handler çoğalmaz
    logging.getLogger("batcave.test").error("deneme hatası")
    for h in logging.getLogger().handlers:
        h.flush()
    text = log_file.read_text(encoding="utf-8")
    assert text.count("deneme hatası") == 1
    root = logging.getLogger()
    for h in list(root.handlers):
        root.removeHandler(h)
        h.close()


def test_settings_unknown_keys_and_bad_types_fall_back(tmp_path: Path) -> None:
    from batcave.services.settings_manager import SettingsManager

    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"refresh_interval_ms": "çok hızlı", "kotu": 1}))
    sm = SettingsManager(path)
    assert sm.load().refresh_interval_ms == 2000
    assert path.with_suffix(".json.bak").exists()


def test_logging_without_console_windowed_exe(tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows pencereli exe: sys.stderr None; günlük yine dosyaya yazılır."""
    import sys

    monkeypatch.setattr(sys, "stderr", None)
    log_file = tmp_path / "batcave.log"
    configure_logging(log_file)
    root = logging.getLogger()
    try:
        assert len(root.handlers) == 1
        logging.getLogger("batcave.test").warning("konsolsuz")
        root.handlers[0].flush()
        assert "konsolsuz" in log_file.read_text(encoding="utf-8")
    finally:
        for h in list(root.handlers):
            root.removeHandler(h)
            h.close()


def test_tail_lines_uses_given_opener(tmp_path: Path) -> None:
    import io

    from batcave.backends import packet_log as pl

    seen = []

    def opener(p: Path) -> io.StringIO:
        seen.append(p)
        return io.StringIO("#Fields: x\na\nb\nc\n")

    assert pl.tail_lines(tmp_path / "x.log", 2, opener=opener) == ["#Fields: x\n", "b\n", "c\n"]
    assert seen == [tmp_path / "x.log"]
