"""Ürün Phase 3 arayüzü: geçici/kalıcı kural, açılış servisi onayı, Ayarlar > Başlangıç.

Demo backend kullanılır: gerçek firewall'a, pkexec/UAC'ye veya systemd'ye dokunulmaz.
"""

from __future__ import annotations

from typing import Any

import pytest

pytest.importorskip("PySide6")

from batcave.gui.data.rules import (  # noqa: E402
    BOOT_HOOK_NOTE_LINUX,
    BOOT_HOOK_NOTE_WINDOWS,
    ManagerRulesProvider,
    rule_row,
)
from batcave.gui.data.settings import ManagerSettingsProvider  # noqa: E402
from batcave.gui.demo import demo_manager  # noqa: E402
from batcave.gui.pages.firewall_rules import FirewallRulesPage  # noqa: E402
from batcave.gui.pages.rule_dialog import RuleDialog  # noqa: E402
from batcave.gui.pages.settings import SettingsPage  # noqa: E402
from batcave.models.firewall import Action, Direction, FirewallRule  # noqa: E402


def _page(qtbot: Any, platform: str) -> tuple[FirewallRulesPage, Any]:
    mgr = demo_manager(platform)
    page = FirewallRulesPage(ManagerRulesProvider(mgr, requires_prompt=False))
    qtbot.addWidget(page)
    page.refresh()
    qtbot.waitUntil(lambda: page.table.rowCount() == 11, timeout=3000)
    return page, mgr


def _fill(dlg: RuleDialog, name: str, temporary: bool) -> None:
    dlg.name.input.setText(name)
    dlg.action.set_value(1)
    dlg.protocol.setCurrentIndex(0)
    dlg.local_ports.input.setText("8080")
    dlg.lifetime.set_value(1 if temporary else 0)


@pytest.mark.parametrize(("platform", "temporary", "note"), [
    ("linux", False, BOOT_HOOK_NOTE_LINUX),      # Linux: kalıcı kural servis ister
    ("windows", True, BOOT_HOOK_NOTE_WINDOWS),   # Windows: geçici kural görev ister
])
def test_first_rule_needing_boot_hook_asks_and_installs(
        qtbot: Any, platform: str, temporary: bool, note: str) -> None:
    page, mgr = _page(qtbot, platform)
    dlg = page.open_add_dialog()
    _fill(dlg, "Test kuralı", temporary)
    assert dlg.save.isEnabled()
    dlg._on_save()
    assert note in page.last_confirm.details.text()
    page.last_confirm.accept()
    qtbot.waitUntil(lambda: not page._busy, timeout=3000)
    assert mgr.backend.boot_hook is True
    rule = next(r for r in page._rules if r.name == "Test kuralı")
    assert rule.temporary is temporary
    assert rule_row(rule)[7] == ("Etkin · geçici" if temporary else "Etkin")

    dlg = page.open_add_dialog()                 # artık kurulu: not tekrar gösterilmez
    _fill(dlg, "İkinci kural", temporary)
    dlg._on_save()
    assert note not in page.last_confirm.details.text()
    page.last_confirm.reject()


def test_rule_not_needing_boot_hook_has_no_note(qtbot: Any) -> None:
    page, mgr = _page(qtbot, "linux")
    dlg = page.open_add_dialog()
    _fill(dlg, "Geçici deneme", temporary=True)
    dlg._on_save()
    assert BOOT_HOOK_NOTE_LINUX not in page.last_confirm.details.text()
    page.last_confirm.accept()
    qtbot.waitUntil(lambda: not page._busy, timeout=3000)
    assert mgr.backend.boot_hook is False


def test_dialog_lifetime_roundtrip_and_hidden_for_system_rules(qtbot: Any) -> None:
    rule = FirewallRule("Geçici", Direction.INBOUND, Action.BLOCK, temporary=True,
                        id="abcdefabcdef", managed=True)
    dlg = RuleDialog(rule)
    qtbot.addWidget(dlg)
    assert dlg.lifetime.value == 1 and "yeniden başlatılınca" in dlg.lifetime_note.text()
    assert dlg.result_rule().temporary
    dlg.lifetime.set_value(0)
    assert not dlg.result_rule().temporary
    system = RuleDialog(FirewallRule("mDNS", Direction.INBOUND, Action.ALLOW), read_only=True)
    qtbot.addWidget(system)
    assert system.lifetime_row.isHidden()


def test_block_from_connection_opens_new_rule_not_copy(qtbot: Any) -> None:
    page, _ = _page(qtbot, "windows")
    draft = FirewallRule("Engelle 198.51.100.7", Direction.OUTBOUND, Action.BLOCK,
                         destination="198.51.100.7")
    dlg = page.open_add_dialog(draft)
    assert dlg.windowTitle() == "Yeni kural"
    assert dlg.name.text() == "Engelle 198.51.100.7"         # "(kopya)" eklenmez
    assert dlg.current_rule().id is None
    dlg.reject()


def test_settings_startup_shows_and_removes_boot_hook(qtbot: Any) -> None:
    mgr = demo_manager("linux")
    mgr.backend.boot_hook = True
    rules = ManagerRulesProvider(mgr, requires_prompt=False)
    page = SettingsPage(ManagerSettingsProvider(None), rules)
    qtbot.addWidget(page)
    page.select_category("startup")
    row = page.boot_hook_row
    assert row is not None
    qtbot.waitUntil(lambda: row.badge.text() == "Kurulu", timeout=3000)
    assert row.remove_button.isEnabled()
    row._confirm_remove()
    assert "Firewall'daki mevcut kurallara dokunulmaz" in row.last_confirm.message.text()
    row.last_confirm.accept()
    qtbot.waitUntil(lambda: row.badge.text() == "Kurulu değil", timeout=3000)
    assert mgr.backend.boot_hook is False and not row.remove_button.isEnabled()


def test_confirm_dialog_grows_to_fit_long_details(qtbot: Any) -> None:
    from batcave.gui.components.dialogs import ConfirmDialog

    long = " ".join(["Kalıcı kural açılışta geri yüklenir."] * 12)
    dlg = ConfirmDialog("Kural eklensin mi?", "Kısa mesaj.", details=long)
    qtbot.addWidget(dlg)
    dlg.show()
    lay = dlg.layout()
    assert lay is not None
    assert dlg.height() >= lay.totalHeightForWidth(dlg.width())
    dlg.reject()
