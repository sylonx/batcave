"""Design Phase 3: Dashboard (demo verisiyle, backend'siz)."""

from datetime import datetime, timedelta
from typing import Any

import numpy as np
import pytest

from batcave.gui.components.charts import TrafficSampler
from batcave.gui.components.states import ViewState
from batcave.gui.data.dashboard import (
    Counters,
    DemoDashboardProvider,
    RuleSummary,
    SyntheticTrafficSource,
)
from batcave.gui.demo import demo_manager, sample_rules
from batcave.gui.formatting import format_bytes, format_count, format_rate, format_relative
from batcave.gui.pages.dashboard import WIDE_BREAKPOINT, DashboardPage
from batcave.gui.themes import Status


def test_formatting() -> None:
    assert format_bytes(512) == "512 B"
    assert format_bytes(1536) == "1.5 KB"
    assert format_rate(3 * 1024 * 1024) == "3.0 MB/s"
    assert format_count(2418) == "2.418" and format_count(None) == "-"
    now = datetime(2026, 1, 1, 12, 0)
    assert format_relative(now - timedelta(seconds=10), now) == "az önce"
    assert format_relative(now - timedelta(minutes=5), now) == "5 dk önce"


def test_rule_summary() -> None:
    s = RuleSummary.from_rules(sample_rules())
    assert (s.total, s.managed, s.disabled, s.allow, s.block) == (11, 6, 2, 8, 3)
    assert s.inbound + s.outbound == 11


class StepSource:
    def __init__(self) -> None:
        self.sent, self.recv = 0, 0

    def read(self) -> tuple[int, int]:
        self.sent += 1000
        self.recv += 5000
        return self.sent, self.recv


def test_sampler_computes_rates_and_history(qapp: Any) -> None:
    s = TrafficSampler(StepSource(), interval_ms=1000)
    for _ in range(4):
        s.tick()
    assert s.samples == 3  # ilk okuma yalnizca taban
    assert s.up[-1] == 1000 and s.down[-1] == 5000
    assert s.total_down == 15000
    assert np.count_nonzero(s.down) == 3


def test_sampler_never_negative_on_counter_reset(qapp: Any) -> None:
    class Reset:
        vals = [(1000, 1000), (10, 10)]

        def read(self) -> tuple[int, int]:
            return self.vals.pop(0)

    s = TrafficSampler(Reset())
    s.tick()
    s.tick()
    assert s.up[-1] == 0 and s.down[-1] == 0


def test_synthetic_traffic_is_monotonic() -> None:
    t = [0.0]
    src = SyntheticTrafficSource(clock=lambda: t[0])
    last = src.read()
    for _ in range(50):
        t[0] += 1
        cur = src.read()
        assert cur[0] >= last[0] and cur[1] >= last[1]
        last = cur


@pytest.fixture
def demo_page(qtbot: Any) -> DashboardPage:
    mgr = demo_manager("linux")
    page = DashboardPage(mgr, DemoDashboardProvider(mgr))
    qtbot.addWidget(page)
    page.resize(1300, 900)
    page.show()
    return page


def test_demo_dashboard_loads_everything(demo_page: DashboardPage, qtbot: Any) -> None:
    qtbot.waitUntil(lambda: demo_page.status_card.value.text() == "Aktif", timeout=3000)
    qtbot.waitUntil(lambda: demo_page.rules_card.view.state is ViewState.CONTENT, timeout=3000)
    qtbot.waitUntil(lambda: len(demo_page.events_card.list.rows) == 6, timeout=3000)
    qtbot.waitUntil(lambda: demo_page.blocked_card.value.text() != "-", timeout=3000)
    assert demo_page.rules_card.total.text() == "11"
    assert len(demo_page.system_card.cap_badges) == 8
    assert demo_page.sampler.running  # gorunurken ornekleme acik


def test_sampling_stops_when_hidden(demo_page: DashboardPage) -> None:
    demo_page.hide()
    assert not demo_page.sampler.running


def test_responsive_layout(demo_page: DashboardPage, qtbot: Any) -> None:
    def col_of(w: Any) -> int:
        idx = demo_page.grid.indexOf(w)
        return demo_page.grid.getItemPosition(idx)[1]

    demo_page.resize(WIDE_BREAKPOINT + 200, 900)
    qtbot.wait(20)
    assert col_of(demo_page.allowed_card) == 9  # 4 kart yan yana
    demo_page.resize(WIDE_BREAKPOINT - 100, 900)
    qtbot.wait(20)
    assert col_of(demo_page.allowed_card) == 6  # 2x2


def test_navigation_signals(demo_page: DashboardPage, qtbot: Any) -> None:
    with qtbot.waitSignal(demo_page.navigate_requested) as sig:
        demo_page.rules_card.manage.click()
    assert sig.args == ["rules"]
    with qtbot.waitSignal(demo_page.navigate_requested) as sig:
        demo_page.events_card.all.click()
    assert sig.args == ["events"]


def test_firewall_error_state(demo_page: DashboardPage) -> None:
    demo_page._on_firewall_error(RuntimeError("Yetki isteği iptal edildi"))
    assert demo_page.status_card.value.text() == "Okunamadı"
    assert demo_page.rules_card.view.state is ViewState.ERROR


def test_unmeasured_counters_are_shown_honestly(demo_page: DashboardPage) -> None:
    demo_page._on_counters(Counters(None, None, None))
    assert demo_page.blocked_card.value.text() == "-"
    assert demo_page.blocked_card.caption.text() == "Bağlantı günlüğü yok"
    assert demo_page.active_card.caption.text() == "Okunamadı"


def test_live_provider_on_linux_does_not_prompt_on_open(qtbot: Any,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    """Linux'ta yetkisiz kullanicida dashboard acilisinda pkexec cagrilmamali."""
    import batcave.gui.data.dashboard as d
    from batcave.core.privileges import PrivilegeLevel

    mgr = demo_manager("linux")
    calls: list[str] = []
    monkeypatch.setattr(mgr, "snapshot", lambda: calls.append("snapshot"))
    real_overview = mgr.overview

    def overview() -> Any:
        ov = real_overview()
        from dataclasses import replace

        return replace(ov, privilege=PrivilegeLevel.STANDARD)

    monkeypatch.setattr(mgr, "overview", overview)
    provider = d.LiveDashboardProvider(mgr)
    assert provider.status_requires_prompt
    page = DashboardPage(mgr, provider)
    qtbot.addWidget(page)
    page.show()
    qtbot.wait(100)
    assert calls == []
    assert page.status_card.value.text() == "Kontrol edilmedi"
    assert provider.recent_events() == []


def test_main_window_header_follows_firewall_status(qtbot: Any) -> None:
    from batcave.gui.demo import demo_window

    w = demo_window("windows")
    qtbot.addWidget(w)
    w.show()
    qtbot.waitUntil(lambda: w.header.system_status.label.text() == "Firewall aktif",
                    timeout=3000)
    assert w.header.system_status.label.property("status") == Status.SUCCESS.value
