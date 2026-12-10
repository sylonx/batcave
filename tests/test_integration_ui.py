"""Design Phase 5: sayfalar arası entegrasyon ve ortak klavye kisayollari (demo verisiyle)."""

from __future__ import annotations

from typing import Any

import pytest

pytest.importorskip("PySide6")

from PySide6.QtCore import Qt  # noqa: E402

from batcave.gui.data.dashboard import EventKind  # noqa: E402
from batcave.gui.demo import demo_window  # noqa: E402
from batcave.gui.main_window import MainWindow  # noqa: E402
from batcave.gui.navigation import index_of  # noqa: E402


@pytest.fixture
def win(qtbot: Any) -> MainWindow:
    w = demo_window("windows")
    qtbot.addWidget(w)
    w.resize(1440, 900)
    w.show()
    return w


def _load_rules(qtbot: Any, w: MainWindow) -> None:
    w.navigate("rules")
    qtbot.waitUntil(lambda: w.rules_page.table.rowCount() == 11, timeout=3000)


def test_dashboard_events_come_from_security_events(qtbot: Any, win: MainWindow) -> None:
    newest = max(win.providers.events.events(), key=lambda e: e.time)
    qtbot.waitUntil(lambda: len(win.dashboard.events_card.list.rows) == 6, timeout=3000)
    first = win.dashboard.events_card.list.rows[0]
    texts = [lbl.text() for lbl in first.findChildren(type(win.dashboard.events_card.title))]
    assert newest.title in texts


def test_rule_change_updates_events_dashboard_and_header(qtbot: Any, win: MainWindow) -> None:
    _load_rules(qtbot, win)
    assert win.dashboard.rules_card.total.text() == "11"
    page = win.rules_page
    dlg = page.open_add_dialog()
    dlg.name.input.setText("Entegrasyon kuralı")
    dlg.save.click()
    page.last_confirm.confirm.click()
    qtbot.waitUntil(lambda: win.dashboard.rules_card.total.text() == "12", timeout=3000)
    latest = win.providers.events.events()[0]
    assert latest.kind is EventKind.RULE_CHANGE
    assert "Entegrasyon kuralı" in latest.title
    assert "aktif" in win.header.system_status.label.text().lower()


def test_keyboard_shortcuts(qtbot: Any, win: MainWindow) -> None:
    _load_rules(qtbot, win)
    win.focus_search()
    assert win.rules_page.search.hasFocus() or not win.isActiveWindow()

    win.navigate("events")
    qtbot.waitUntil(lambda: win.events_page.table.rowCount() > 0, timeout=3000)
    win.events_page.table.selectRow(0)
    assert win.events_page.details.isVisibleTo(win.events_page)
    win.close_details()
    assert not win.events_page.details.isVisibleTo(win.events_page)

    win.new_rule()
    assert win.content.currentIndex() == index_of("rules")
    dialogs = [d for d in win.rules_page.findChildren(object)
               if type(d).__name__ == "RuleDialog" and d.isVisible()]
    assert dialogs and dialogs[-1].windowTitle() == "Yeni kural"
    dialogs[-1].reject()


def test_delete_key_asks_before_deleting(qtbot: Any, win: MainWindow) -> None:
    _load_rules(qtbot, win)
    page = win.rules_page
    for r in range(page.table.rowCount()):
        if page.table.item(r, 0).text() == "Telnet engelle":
            page.table.selectRow(r)
    page.table.setFocus()
    qtbot.keyClick(page.table, Qt.Key.Key_Delete)
    confirm = page.last_confirm
    assert confirm.isVisible() and confirm.cancel.isDefault()
    confirm.reject()
    assert "Telnet engelle" in [page.table.item(r, 0).text()
                                for r in range(page.table.rowCount())]


def test_refresh_shortcut_targets_current_page(qtbot: Any, win: MainWindow) -> None:
    win.navigate("connections")
    qtbot.waitUntil(lambda: win.connections_page.table.rowCount() > 0, timeout=3000)
    calls: list[int] = []
    win.connections_page.refresh = lambda: calls.append(1)  # type: ignore[method-assign]
    win.refresh_current()
    assert calls == [1]


def test_saved_interval_reaches_dashboard(qtbot: Any, win: MainWindow) -> None:
    win.settings_page.rows["refresh_interval_ms"].control.setValue(4000)
    win.settings_page.save()
    assert win.dashboard._counter_timer.interval() == 4000
    assert win.connections_page._timer.interval() == 4000


def test_logo_used_in_window_icon_and_sidebar(win: MainWindow) -> None:
    from batcave.gui.components.sidebar import LogoMark

    assert not win.windowIcon().isNull()
    assert win.sidebar.findChildren(LogoMark)


def test_dashboard_counters_match_security_events(qtbot: Any, win: MainWindow) -> None:
    from datetime import datetime

    today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    evs = [e for e in win.providers.events.events() if e.time >= today]
    blocked = sum(e.kind is EventKind.BLOCKED for e in evs)
    win.dashboard.refresh_counters()
    qtbot.waitUntil(lambda: win.dashboard.blocked_card.value.text() == str(blocked),
                    timeout=3000)
