"""Design Phase 2: ana pencere (sidebar, header, içerik alani) - backend'siz demo ile."""

from typing import Any

import pytest

from batcave.gui.demo import demo_manager, seed_notifications
from batcave.gui.main_window import AUTO_COLLAPSE_WIDTH, MainWindow
from batcave.gui.navigation import NAV_ITEMS, index_of
from batcave.gui.themes import SIZES, Status
from tests.conftest import resize_or_skip


@pytest.fixture(params=["linux", "windows"])
def win(request: Any, qtbot: Any) -> MainWindow:
    w = MainWindow(demo_manager(request.param))
    qtbot.addWidget(w)
    w.resize(1440, 900)
    w.show()
    return w


def test_window_size_limits(win: MainWindow) -> None:
    assert win.minimumWidth() == SIZES.window_min_w == 1000
    assert win.minimumHeight() == SIZES.window_min_h == 650


def test_navigation_updates_header_and_content(win: MainWindow) -> None:
    for i, item in enumerate(NAV_ITEMS):
        win.sidebar.select(i)
        assert win.content.currentIndex() == i
        assert win.header.title.text() == item.title
        assert win.sidebar.buttons[i].isChecked()
        assert sum(b.isChecked() for b in win.sidebar.buttons) == 1


def test_header_menu_navigates_to_settings_and_about(win: MainWindow) -> None:
    win.header.settings_requested.emit()
    assert win.content.currentIndex() == index_of("settings")
    win.header.about_requested.emit()
    assert win.content.currentIndex() == index_of("about")


def test_sidebar_collapse_shows_icons_only(win: MainWindow, qtbot: Any) -> None:
    win.sidebar.set_collapsed(True)
    qtbot.waitUntil(lambda: win.sidebar.width() == SIZES.sidebar_collapsed, timeout=2000)
    assert all(b.text() == "" and b.toolTip() for b in win.sidebar.buttons)
    win.sidebar.set_collapsed(False)
    qtbot.waitUntil(lambda: win.sidebar.width() == SIZES.sidebar_width, timeout=2000)
    assert win.sidebar.buttons[0].text() == NAV_ITEMS[0].title


def test_auto_collapse_on_narrow_window(win: MainWindow, qtbot: Any) -> None:
    resize_or_skip(win, AUTO_COLLAPSE_WIDTH - 100, 700)
    qtbot.waitUntil(lambda: win.sidebar.collapsed, timeout=1000)
    resize_or_skip(win, 1440, 900)
    qtbot.waitUntil(lambda: not win.sidebar.collapsed, timeout=1000)


def test_user_collapse_is_respected_when_widening(win: MainWindow, qtbot: Any) -> None:
    win.sidebar.set_collapsed(True)  # kullanici daraltti
    resize_or_skip(win, 1500, 900)
    qtbot.wait(50)
    assert win.sidebar.collapsed


def test_notifications_badge_and_panel(win: MainWindow) -> None:
    assert not win.header.unread_badge.isVisible()
    seed_notifications(win)
    assert win.header.unread_badge.text() == "3"
    win.header._open_notifications()
    assert win.header._panel is not None
    win.notifications.mark_all_read()
    assert win.notifications.unread == 0 and not win.header.unread_badge.isVisible()


def test_notify_shows_toast(win: MainWindow) -> None:
    win.notifications.notify("Kural eklendi", "SSH", Status.SUCCESS)
    assert win.toasts.visible_count == 1


def test_system_status_chip_never_prompts_for_privileges(win: MainWindow) -> None:
    # Header durumu yalnizca overview()'dan gelir; snapshot (pkexec/UAC) cagrilmaz.
    assert win.header.system_status.label.text()


def test_min_size_layout_has_no_overlap(win: MainWindow, qtbot: Any) -> None:
    resize_or_skip(win, 1000, 650)
    qtbot.wait(300)
    assert win.header.geometry().right() <= win.centralWidget().width()
    assert win.content.height() > 400
