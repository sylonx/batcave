from typing import Any

import pytest

pytest.importorskip("PySide6")

from batcave.backends.linux import LinuxFirewallBackend  # noqa: E402
from batcave.backends.windows import WindowsFirewallBackend  # noqa: E402
from batcave.core.platform_info import detect_platform  # noqa: E402
from batcave.gui.main_window import MainWindow  # noqa: E402
from batcave.gui.navigation import NAV_ITEMS  # noqa: E402
from batcave.services.elevation import ElevationResult, ElevationService  # noqa: E402
from batcave.services.firewall_manager import FirewallManager  # noqa: E402


class FakeElevation(ElevationService):
    def __init__(self) -> None:
        pass

    def is_supported(self) -> tuple[bool, str]:
        return True, "test"

    def run(self, operation: str, params: Any = None) -> ElevationResult:
        return ElevationResult(True, {"privilege": "elevated"})


@pytest.mark.parametrize(
    ("plat", "backend"),
    [("linux", LinuxFirewallBackend(lambda: None)), ("win32", WindowsFirewallBackend())],
)
def test_main_window_builds_for_both_platforms(qtbot: Any, plat: str, backend: Any) -> None:
    mgr = FirewallManager(detect_platform(plat), backend, FakeElevation())
    win = MainWindow(mgr)
    qtbot.addWidget(win)
    assert win.content.count() == len(NAV_ITEMS) == 8
    for i in range(len(NAV_ITEMS)):
        win.sidebar.select(i)
        assert win.content.currentIndex() == i


def test_dashboard_elevation_runs_in_background(qtbot: Any) -> None:
    mgr = FirewallManager(
        detect_platform("linux"), LinuxFirewallBackend(lambda: None), FakeElevation()
    )
    win = MainWindow(mgr)
    qtbot.addWidget(win)
    dash = win.content.page_at(0)
    dash.elev_button.click()
    qtbot.waitUntil(lambda: "Başarılı" in dash.elev_result.text(), timeout=3000)
    assert len(dash.system_card.cap_badges) == 8


class SnapshotExecutor:
    def __call__(self, op: str, params: dict) -> dict:
        from batcave.backends.nft import parse_ruleset
        from batcave.models.firewall import status_to_dict
        from tests.test_nft import RULESET

        status, rules = parse_ruleset(RULESET)
        return {"status": status_to_dict(status), "rules": [r.to_dict() for r in rules]}


def test_rules_page_loads_and_filters(qtbot: Any) -> None:
    from batcave.gui.data.rules import ManagerRulesProvider
    from batcave.gui.pages.firewall_rules import FirewallRulesPage

    mgr = FirewallManager(
        detect_platform("linux"),
        LinuxFirewallBackend(lambda: "/usr/sbin/nft", executor=SnapshotExecutor()),
        FakeElevation(),
    )
    page = FirewallRulesPage(ManagerRulesProvider(mgr, requires_prompt=True))
    qtbot.addWidget(page)
    # Linux'ta yetki istemi acmamak icin kendiliginden yuklenmez
    assert page.view.state.value == "empty"
    page.refresh()
    qtbot.waitUntil(lambda: page.table.rowCount() == 3, timeout=3000)
    page.owner_filter.setCurrentIndex(1)  # yalnizca Batcave
    assert page.table.rowCount() == 1
    page.owner_filter.setCurrentIndex(0)
    page.search.setText("jump")
    assert page.table.rowCount() == 1


def test_rules_page_shows_errors(qtbot: Any) -> None:
    from batcave.core.errors import PrivilegeError
    from batcave.gui.data.rules import ManagerRulesProvider
    from batcave.gui.pages.firewall_rules import FirewallRulesPage

    def failing(op: str, params: dict) -> dict:
        raise PrivilegeError("iptal edildi")

    mgr = FirewallManager(
        detect_platform("linux"), LinuxFirewallBackend(lambda: None, executor=failing),
        FakeElevation(),
    )
    page = FirewallRulesPage(ManagerRulesProvider(mgr, requires_prompt=True))
    qtbot.addWidget(page)
    seen: list[str] = []
    page.notify.connect(lambda t, m, s: seen.append(m))
    page.refresh()
    qtbot.waitUntil(lambda: page.view.state.value == "error", timeout=3000)
    assert "iptal" in page.view.error.message.text()
    assert seen and "iptal" in seen[0]
    assert page.refresh_button.isEnabled()
