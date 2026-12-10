"""Design Phase 4: uygulama sayfaları (demo saglayicilarla, gerçek sisteme dokunmadan)."""

from __future__ import annotations

import csv
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("PySide6")

from batcave.gui.components.tables import DataTable  # noqa: E402
from batcave.gui.data.applications import AppAccess, DemoApplicationsProvider  # noqa: E402
from batcave.gui.data.connections import DemoConnectionsProvider  # noqa: E402
from batcave.gui.data.dashboard import EventKind  # noqa: E402
from batcave.gui.data.events import DemoEventsProvider, SecurityEvent, export_csv  # noqa: E402
from batcave.gui.data.monitor import DemoMonitorProvider  # noqa: E402
from batcave.gui.data.rules import ManagerRulesProvider, risk_warning, rule_row  # noqa: E402
from batcave.gui.data.settings import CATEGORIES, SETTINGS, ManagerSettingsProvider  # noqa: E402
from batcave.gui.demo import demo_manager, demo_window  # noqa: E402
from batcave.gui.pages.about import NOT_SET, AboutPage  # noqa: E402
from batcave.gui.pages.applications import ApplicationsPage  # noqa: E402
from batcave.gui.pages.connections import ConnectionsPage  # noqa: E402
from batcave.gui.pages.events import CUSTOM, EventsPage  # noqa: E402
from batcave.gui.pages.firewall_rules import FirewallRulesPage  # noqa: E402
from batcave.gui.pages.monitor import ALL, MonitorPage  # noqa: E402
from batcave.gui.pages.settings import SettingsPage  # noqa: E402
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol  # noqa: E402
from batcave.services.settings_manager import SettingsManager  # noqa: E402

# ---- yardimcilar ------------------------------------------------------------------------


def rules_page(qtbot: Any, platform: str = "windows") -> FirewallRulesPage:
    mgr = demo_manager(platform)
    page = FirewallRulesPage(ManagerRulesProvider(mgr, requires_prompt=False))
    qtbot.addWidget(page)
    page.refresh()
    qtbot.waitUntil(lambda: page.table.rowCount() == 11, timeout=3000)
    return page


def select(page: Any, name: str) -> None:
    for r in range(page.table.rowCount()):
        if page.table.item(r, 0).text() == name:
            page.table.selectRow(r)
            return
    raise AssertionError(name)


def names(page: Any) -> list[str]:
    return [page.table.item(r, 0).text() for r in range(page.table.rowCount())]


# ---- DataTable --------------------------------------------------------------------------


def test_table_sorts_numbers_naturally_and_keeps_selection(qtbot: Any) -> None:
    t = DataTable(["Ad", "PID"])
    qtbot.addWidget(t)
    t.set_rows([["b", "10"], ["a", "9"], ["c", "100"]], keys=["b", "a", "c"])
    t.sortByColumn(1, t.horizontalHeader().sortIndicatorOrder().AscendingOrder)
    assert [t.item(r, 1).text() for r in range(3)] == ["9", "10", "100"]
    t.select_key("c")
    t.set_rows([["c", "100"], ["d", "1"]], keys=["c", "d"])
    assert t.selected_key() == "c"


# ---- Firewall Rules ---------------------------------------------------------------------


def test_rule_row_columns_match_spec() -> None:
    r = FirewallRule("SSH", Direction.INBOUND, Action.ALLOW, Protocol.TCP, local_ports="22",
                     source="10.0.0.0/8")
    assert rule_row(r) == ["SSH", "Gelen", "İzin ver", "TCP", "10.0.0.0/8", "Herhangi", "22",
                           "Etkin"]


def test_risk_warning_detects_lockout_rules() -> None:
    block_all = FirewallRule("x", Direction.INBOUND, Action.BLOCK)
    assert "TÜM gelen" in risk_warning(block_all)
    ssh = FirewallRule("x", Direction.INBOUND, Action.BLOCK, Protocol.TCP, local_ports="22")
    assert "SSH" in risk_warning(ssh)
    assert risk_warning(FirewallRule("x", Direction.INBOUND, Action.ALLOW)) == ""
    narrow = FirewallRule("x", Direction.OUTBOUND, Action.BLOCK, Protocol.TCP,
                          remote_ports="23")
    assert risk_warning(narrow) == ""


def test_rules_filters_and_search(qtbot: Any) -> None:
    page = rules_page(qtbot)
    page.action_filter.setCurrentIndex(2)  # Engelle
    assert set(names(page)) == {"Telnet engelle", "Şüpheli ağ", "Veritabanı yalnızca yerel"}
    page.state_filter.setCurrentIndex(2)   # Devre disi
    assert names(page) == ["Şüpheli ağ"]
    page.action_filter.setCurrentIndex(0)
    page.state_filter.setCurrentIndex(0)
    page.owner_filter.setCurrentIndex(2)   # sistem
    assert all(not r.managed for r in page.visible_rules())
    page.owner_filter.setCurrentIndex(0)
    page.search.setText("192.168.1.0")
    assert names(page) == ["SSH sadece LAN"]
    page.search.setText("zzz-yok")
    assert page.view.state.value == "empty"


def test_system_rules_are_read_only(qtbot: Any) -> None:
    page = rules_page(qtbot)
    select(page, "Core Networking - DNS (UDP-Out)")
    assert page.selection_bar.isVisible() or not page.isVisible()
    assert not page.delete_button.isEnabled()
    assert not page.toggle_button.isEnabled()
    assert page.edit_button.text() == "Görüntüle"
    dlg = page.edit_selected()
    assert dlg is not None and dlg.windowTitle() == "Kural ayrıntıları"
    assert dlg.name.input.isReadOnly()
    dlg.reject()


def test_add_rule_validates_confirms_and_notifies(qtbot: Any) -> None:
    page = rules_page(qtbot)
    seen: list[tuple[str, str]] = []
    page.notify.connect(lambda t, m, s: seen.append((t, m)))
    dlg = page.open_add_dialog()
    assert not dlg.save.isEnabled()          # bos ad
    dlg.name.input.setText("Yeni HTTPS")
    dlg.local_ports.input.setText("443x")
    assert not dlg.save.isEnabled()
    assert "Geçersiz" in dlg.local_ports.helper.text()
    dlg.local_ports.input.setText("443")
    dlg.protocol.setCurrentIndex(2)          # Tumu + port -> gecersiz
    assert not dlg.save.isEnabled() and dlg.form_error.isVisibleTo(dlg)
    dlg.protocol.setCurrentIndex(0)
    dlg.source.input.setText("10.0.0.0/8")
    assert dlg.save.isEnabled()
    dlg.save.click()
    confirm = page.last_confirm
    assert confirm.cancel.isDefault()        # yanlislikla Enter onaylamaz
    confirm.confirm.click()
    qtbot.waitUntil(lambda: "Yeni HTTPS" in names(page), timeout=3000)
    assert seen[-1] == ("Kural eklendi", "Yeni HTTPS")
    added = page.selected_rule()
    assert added is not None and added.managed and added.id


def test_cancelled_confirmation_changes_nothing(qtbot: Any) -> None:
    page = rules_page(qtbot)
    dlg = page.open_add_dialog()
    dlg.name.input.setText("Vazgeçilecek")
    dlg.save.click()
    page.last_confirm.cancel.click()
    qtbot.wait(50)
    assert "Vazgeçilecek" not in names(page)


def test_risky_rule_uses_danger_confirmation(qtbot: Any) -> None:
    page = rules_page(qtbot)
    dlg = page.open_add_dialog()
    dlg.name.input.setText("Hepsini engelle")
    dlg.action.set_value(1)
    assert dlg.risk.isVisibleTo(dlg)
    dlg.save.click()
    assert page.last_confirm.confirm.property("variant") == "danger"
    page.last_confirm.reject()


def test_edit_toggle_and_delete_managed_rule(qtbot: Any) -> None:
    page = rules_page(qtbot, "windows")
    select(page, "Telnet engelle")
    dlg = page.edit_selected()
    assert dlg is not None and dlg.name.text() == "Telnet engelle"
    dlg.name.input.setText("Telnet ve rlogin engelle")
    dlg.remote_ports.input.setText("23,513")
    dlg.save.click()
    page.last_confirm.confirm.click()
    qtbot.waitUntil(lambda: "Telnet ve rlogin engelle" in names(page), timeout=3000)
    rule = page.selected_rule()
    assert rule is not None and rule.remote_ports == "23,513"

    assert page.toggle_button.isEnabled()
    page.toggle_selected()
    page.last_confirm.confirm.click()
    qtbot.waitUntil(lambda: not page.selected_rule().enabled, timeout=3000)

    page.delete_selected()
    assert page.last_confirm.confirm.property("variant") == "danger"
    page.last_confirm.confirm.click()
    qtbot.waitUntil(lambda: "Telnet ve rlogin engelle" not in names(page), timeout=3000)


def test_linux_disable_keeps_rule_in_batcave(qtbot: Any) -> None:
    """Phase 3: nftables'ta devre dışı = firewall'dan kaldır + Batcave'de sakla."""
    page = rules_page(qtbot, "linux")
    select(page, "SSH sadece LAN")
    assert page.toggle_button.isEnabled()
    assert "Batcave'de saklanır" in page.toggle_button.toolTip()
    page.toggle_selected()
    assert "firewall'dan kaldırılır" in page.last_confirm.details.text()
    page.last_confirm.accept()
    qtbot.waitUntil(lambda: not page._busy, timeout=3000)
    rule = page.selected_rule()
    assert rule is not None and not rule.enabled
    assert rule_row(rule)[7] == "Devre dışı"
    mgr = page._provider._manager  # type: ignore[attr-defined]
    assert all(r.name != "SSH sadece LAN" for r in mgr.backend.snapshot()[1])  # gerçekten yok
    dlg = page.edit_selected()
    assert dlg is not None
    assert dlg.enabled.isEnabled() and not dlg.enabled.isChecked()
    assert not dlg.program.input.isEnabled()  # Linux: uygulama filtresi yok
    dlg.reject()

    page.toggle_selected()                      # yeniden etkinleştir: aynı kimlik
    page.last_confirm.accept()
    qtbot.waitUntil(lambda: not page._busy, timeout=3000)
    assert any(r.name == "SSH sadece LAN" and r.id == "a1b2c3d4e5f6"
               for r in mgr.backend.snapshot()[1])


def test_rules_page_waits_for_user_on_linux_prompt(qtbot: Any) -> None:
    mgr = demo_manager("linux")
    calls: list[int] = []
    provider = ManagerRulesProvider(mgr, requires_prompt=True)
    original = provider.load
    provider.load = lambda: (calls.append(1), original())[1]  # type: ignore[method-assign]
    page = FirewallRulesPage(provider)
    qtbot.addWidget(page)
    page.show()
    qtbot.wait(50)
    assert calls == []
    assert "yetki" in page.view.empty.title.text()
    page.view.empty.action.click()
    qtbot.waitUntil(lambda: page.table.rowCount() == 11, timeout=3000)
    assert calls == [1]


# ---- Active Connections -----------------------------------------------------------------


def test_connections_filters_and_details(qtbot: Any) -> None:
    page = ConnectionsPage(DemoConnectionsProvider())
    qtbot.addWidget(page)
    page.refresh()
    qtbot.waitUntil(lambda: page.table.rowCount() > 0, timeout=3000)
    total = page.table.rowCount()
    page.protocol_filter.setCurrentIndex(2)  # UDP
    assert all(c.protocol == "UDP" for c in page.visible_items())
    page.protocol_filter.setCurrentIndex(0)
    page.state_filter.setCurrentIndex(2)     # Dinliyor
    assert {c.state for c in page.visible_items()} == {"LISTEN"}
    page.state_filter.setCurrentIndex(0)
    page.search.setText("sshd")
    assert 0 < page.table.rowCount() < total
    page.table.selectRow(0)
    assert page.details.isVisibleTo(page)
    assert page.details.fields.values["PID"].text()


def test_connections_auto_refresh_only_while_visible(qtbot: Any) -> None:
    page = ConnectionsPage(DemoConnectionsProvider(), interval_ms=500)
    qtbot.addWidget(page)
    assert "0.5 sn" in page.auto_label.text()
    page.show()
    assert page._timer.isActive()
    page.auto.setChecked(False)
    assert not page._timer.isActive()
    page.auto.setChecked(True)
    page.hide()
    assert not page._timer.isActive()


def test_connection_creates_rule_draft_in_rules_page(qtbot: Any) -> None:
    w = demo_window("windows")
    qtbot.addWidget(w)
    w.show()
    w.navigate("connections")
    page = w.connections_page
    qtbot.waitUntil(lambda: page.table.rowCount() > 0, timeout=3000)
    page.search.setText("185.199")
    page.table.selectRow(0)
    remote = page.selected().remote_ip
    page.block_button.click()
    assert w.content.currentIndex() == 1  # rules
    dlgs = [d for d in w.rules_page.findChildren(object) if type(d).__name__ == "RuleDialog"]
    dlg = dlgs[-1]
    assert dlg.current_rule().action is Action.BLOCK
    assert remote in (dlg.destination.text(), dlg.source.text())
    dlg.reject()


# ---- Application Control ----------------------------------------------------------------


def test_applications_unsupported_on_linux(qtbot: Any) -> None:
    provider = DemoApplicationsProvider("linux")
    page = ApplicationsPage(provider)
    qtbot.addWidget(page)
    page.refresh()
    n = len(provider.applications())
    qtbot.waitUntil(lambda: page.table.rowCount() == n, timeout=3000)
    assert "desteklenmiyor" in page.banner.title.text()
    page.table.selectRow(0)
    assert not page.block_button.isEnabled() and not page.allow_button.isEnabled()


def test_applications_block_with_confirmation(qtbot: Any) -> None:
    provider = DemoApplicationsProvider("windows")
    page = ApplicationsPage(provider)
    qtbot.addWidget(page)
    page.refresh()
    n = len(provider.applications())
    qtbot.waitUntil(lambda: page.table.rowCount() == n, timeout=3000)
    page.search.setText("spotify")
    page.table.selectRow(0)
    assert page.block_button.isEnabled()
    page.block_button.click()
    assert page.last_confirm.confirm.property("variant") == "danger"
    page.last_confirm.confirm.click()
    qtbot.waitUntil(lambda: any(a.access is AppAccess.BLOCKED and "spotify" in a.name.lower()
                                for a in page._apps), timeout=3000)


# ---- Security Events --------------------------------------------------------------------


def events_page(qtbot: Any) -> EventsPage:
    page = EventsPage(DemoEventsProvider())
    qtbot.addWidget(page)
    page.refresh()
    qtbot.waitUntil(lambda: page.table.rowCount() > 0, timeout=3000)
    return page


def test_events_category_and_search_filters(qtbot: Any) -> None:
    page = events_page(qtbot)
    page.range.setCurrentIndex(3)            # tüm kayıtlar
    assert page.table.rowCount() == 141      # 140 örnek + günlükten içe aktarılan 1
    page.chips.set_value(1)                  # Engellenen
    assert {e.kind for e in page.visible_events()} == {EventKind.BLOCKED}
    assert page.chips.chips[1].text().endswith(str(page.table.rowCount()))
    page.search.setText("203.0.113.45")
    assert all("203.0.113.45" in e.source for e in page.visible_events())
    page.table.selectRow(0)
    assert page.details.isVisibleTo(page)


def test_events_newest_first_and_date_ranges(qtbot: Any) -> None:
    page = events_page(qtbot)
    page.range.setCurrentIndex(0)            # son 1 saat
    cutoff = datetime.now() - timedelta(hours=1, minutes=1)
    assert all(e.time >= cutoff for e in page.visible_events())
    page.range.setCurrentIndex(CUSTOM)
    assert page.date_from.isVisibleTo(page)
    page.range.setCurrentIndex(3)
    first = page.table.item(0, 0).text()
    last = page.table.item(page.table.rowCount() - 1, 0).text()
    to_dt = lambda s: datetime.strptime(s, "%d.%m.%Y %H:%M:%S")  # noqa: E731
    assert to_dt(first) >= to_dt(last)


def test_export_csv_is_injection_safe(tmp_path: Path, qtbot: Any) -> None:
    ev = [SecurityEvent(1, datetime(2026, 12, 10, 8, 0), EventKind.SYSTEM, "=HYPERLINK(1)",
                        "+1", "-cmd", "TCP", "@x", "kural", "a,b", action="=1+1", port=22)]
    out = tmp_path / "e.csv"
    assert export_csv(out, ev) == 1
    rows = list(csv.reader(out.read_text(encoding="utf-8-sig").splitlines()))
    header = rows[0]
    assert header[:3] == ["Zaman", "Kategori", "İşlem"]
    row = dict(zip(header, rows[1], strict=True))
    assert row["İşlem"] == "'=1+1" and row["Olay"] == "'=HYPERLINK(1)"
    assert row["Kaynak IP"] == "'+1" and row["Hedef IP"] == "'-cmd" and row["Süreç"] == "'@x"
    assert row["Port"] == "22" and row["İlgili kural"] == "kural" and row["Ayrıntı"] == "a,b"
    page = events_page(qtbot)
    seen: list[str] = []
    page.notify.connect(lambda t, m, s: seen.append(t))
    n = page.export_to(tmp_path / "page.csv")
    assert n == page.table.rowCount() and seen == ["Olaylar dışa aktarıldı"]
    assert page.export_to(tmp_path / "yok" / "x.csv") == -1
    assert seen[-1] == "Dışa aktarılamadı"


# ---- Network Monitor --------------------------------------------------------------------


def test_monitor_interfaces_and_samples(qtbot: Any) -> None:
    page = MonitorPage(DemoMonitorProvider())
    qtbot.addWidget(page)
    page.refresh_interfaces()
    qtbot.waitUntil(lambda: page.interface.count() == 5, timeout=3000)
    assert page.interface.itemText(0) == ALL
    page.sampler.tick()
    page.sampler.tick()
    assert page.total_down.value.text() != "-"
    page.interface.setCurrentText("eth0")
    assert page.sampler.samples == 0
    assert page.iface_badge.text() == "Kapalı"
    page.sampler.tick()
    page.sampler.tick()
    assert page.download.value.text() == "0 B/s"


# ---- Settings ---------------------------------------------------------------------------


def test_settings_categories_and_locked_rows(qtbot: Any) -> None:
    page = SettingsPage(ManagerSettingsProvider(None))
    qtbot.addWidget(page)
    assert [c.key for c in CATEGORIES] == ["general", "appearance", "notifications",
                                           "monitoring", "logging", "security", "startup"]
    assert page.nav.count() == 7
    assert all(any(d.category == c.key for d in SETTINGS) for c in CATEGORIES)
    confirm = page.rows["confirm_critical_actions"]
    assert not confirm.control.isEnabled() and confirm.control.isChecked()
    assert not page.save_button.isEnabled()


def test_settings_save_persists_and_propagates(qtbot: Any, tmp_path: Path) -> None:
    mgr = SettingsManager(tmp_path / "settings.json")
    page = SettingsPage(ManagerSettingsProvider(mgr))
    qtbot.addWidget(page)
    saved: list[dict] = []
    page.saved.connect(saved.append)
    spin = page.rows["refresh_interval_ms"].control
    spin.setValue(5000)
    assert page.dirty and page.save_button.isEnabled()
    page.discard()
    assert spin.value() == 2000 and not page.dirty
    spin.setValue(5000)
    assert page.save()
    assert SettingsManager(tmp_path / "settings.json").load().refresh_interval_ms == 5000
    assert saved[-1]["refresh_interval_ms"] == 5000
    page.reset_to_defaults()
    assert spin.value() == 2000 and page.dirty


def test_settings_rejects_invalid_values(qtbot: Any) -> None:
    provider = ManagerSettingsProvider(None)
    page = SettingsPage(provider)
    qtbot.addWidget(page)
    errors: list[str] = []
    page.notify.connect(lambda t, m, s: errors.append(t))
    page._values["refresh_interval_ms"] = 10
    assert not page.save()
    assert errors == ["Ayarlar kaydedilemedi"]
    # Kilitli anahtar yazilamaz
    provider.save({"confirm_critical_actions": False})
    assert provider.load()["confirm_critical_actions"] is True


def test_main_window_applies_saved_refresh_interval(qtbot: Any) -> None:
    w = demo_window("linux")
    qtbot.addWidget(w)
    w.settings_page.rows["refresh_interval_ms"].control.setValue(3000)
    w.settings_page.save()
    assert w.connections_page._timer.interval() == 3000


# ---- About ------------------------------------------------------------------------------


def test_about_shows_project_details(qtbot: Any) -> None:
    page = AboutPage(demo_manager("linux"))
    qtbot.addWidget(page)
    assert page.project_list.values["Geliştirici"].text() == "Özer Işıkhan"
    assert "github.com/sylonx/batcave" in page.project_list.values["GitHub"].toolTip() + \
        page.project_list.values["GitHub"].text().replace("\u200b", "")
    assert page.project_list.values["Lisans"].text() == "MIT"
    assert page.github_button.isEnabled()
    assert page.version_badge.text().startswith("v")


def test_about_without_details_shows_placeholders(qtbot: Any) -> None:
    from batcave.gui.data.about import ProjectInfo

    page = AboutPage(demo_manager("linux"), ProjectInfo())
    qtbot.addWidget(page)
    for key in ("Geliştirici", "GitHub", "Lisans"):
        assert page.project_list.values[key].text() == NOT_SET
    assert not page.github_button.isEnabled()


def test_logo_assets_load(qtbot: Any) -> None:
    from batcave.gui.branding import app_icon, logo_image, logo_pixmap

    img = logo_image()
    assert img.hasAlphaChannel() and img.width() > img.height()
    assert not logo_pixmap(40).isNull()
    assert not app_icon().isNull()


# ---- butun pencere ----------------------------------------------------------------------


@pytest.mark.parametrize("platform", ["linux", "windows"])
def test_all_pages_render_in_demo(qtbot: Any, platform: str) -> None:
    w = demo_window(platform)
    qtbot.addWidget(w)
    w.resize(1000, 650)
    w.show()
    for key in ("rules", "connections", "applications", "events", "monitor", "settings",
                "about"):
        w.navigate(key)
        qtbot.wait(30)
    assert type(w.content.page_at(7)).__name__ == "AboutPage"
