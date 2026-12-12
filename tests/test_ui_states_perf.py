"""Design Phase 6: her sayfanin boş / hata durumları ve performans siniri testleri."""

from __future__ import annotations

import time
from datetime import datetime, timedelta
from typing import Any

import pytest

pytest.importorskip("PySide6")

from batcave.gui.components.charts import TrafficChart, TrafficSampler  # noqa: E402
from batcave.gui.data.applications import DemoApplicationsProvider  # noqa: E402
from batcave.gui.data.connections import ConnectionInfo, ConnectionSnapshot  # noqa: E402
from batcave.gui.data.dashboard import EventKind  # noqa: E402
from batcave.gui.data.events import SecurityEvent  # noqa: E402
from batcave.gui.demo import demo_window  # noqa: E402
from batcave.gui.pages.applications import ApplicationsPage  # noqa: E402
from batcave.gui.pages.connections import ConnectionsPage  # noqa: E402
from batcave.gui.pages.events import EventsPage  # noqa: E402
from batcave.gui.pages.monitor import MonitorPage  # noqa: E402


class Boom:
    """Her cagrida hata veren saglayici: hata yutulmamali, ekranda gorunmeli."""

    connection_events = True
    note = ""
    supported = True
    can_modify = False
    support_note = ""

    def snapshot(self) -> Any:
        raise OSError("erişim reddedildi")

    events = applications = interfaces = snapshot

    def traffic(self, name: Any) -> Any:
        class Zero:
            def read(self) -> tuple[int, int]:
                return (0, 0)
        return Zero()

    packets = traffic

    def blocked(self, *a: Any) -> Any:
        raise OSError("erişim reddedildi")

    talkers = usage = latency = totals = add_usage = blocked

    def record(self, *a: Any) -> None:
        raise OSError("yazılamadı")


class Empty(Boom):
    def snapshot(self) -> Any:  # type: ignore[override]
        return ConnectionSnapshot([])

    def events(self) -> Any:  # type: ignore[override]
        return []

    def applications(self) -> Any:  # type: ignore[override]
        return []


@pytest.mark.parametrize("page_cls", [ConnectionsPage, EventsPage, ApplicationsPage])
def test_errors_are_shown_not_swallowed(qtbot: Any, page_cls: Any) -> None:
    page = page_cls(Boom())
    qtbot.addWidget(page)
    page.refresh()
    qtbot.waitUntil(lambda: page.view.state.value == "error", timeout=3000)
    assert "erişim reddedildi" in page.view.error.message.text()
    assert page.refresh_button.isEnabled()


@pytest.mark.parametrize("page_cls", [ConnectionsPage, EventsPage, ApplicationsPage])
def test_empty_state(qtbot: Any, page_cls: Any) -> None:
    page = page_cls(Empty())
    qtbot.addWidget(page)
    page.refresh()
    qtbot.waitUntil(lambda: page.view.state.value == "empty", timeout=3000)
    assert page.view.empty.title.text()


def test_loading_state_before_first_data(qtbot: Any) -> None:
    page = ConnectionsPage(Empty())
    qtbot.addWidget(page)
    assert page.view.state.value == "loading"


def test_monitor_survives_interface_errors(qtbot: Any) -> None:
    page = MonitorPage(Boom())
    qtbot.addWidget(page)
    page.refresh_interfaces()
    qtbot.waitUntil(lambda: "Okunamadı" in page.iface_meta.text(), timeout=3000)
    page.refresh_insights()
    qtbot.waitUntil(lambda: "Okunamadı" in page.blocked_total.text(), timeout=3000)
    page.refresh_latency()
    qtbot.waitUntil(lambda: "erişim reddedildi" in page.internet_ping.caption.text(),
                    timeout=3000)


def test_event_record_failure_is_reported(qtbot: Any) -> None:
    w = demo_window("linux")
    qtbot.addWidget(w)
    w.providers.events = Boom()
    before = len(w.notifications.items)
    w._on_rule_event("Kural eklendi: x", "x")
    assert len(w.notifications.items) == before + 1
    assert w.notifications.items[0].title == "Olay kaydedilemedi"


class ManyConnections:
    def __init__(self, n: int) -> None:
        self._items = [
            ConnectionInfo(f"proc{i % 50}", 1000 + i % 400, "192.168.1.24", 40000 + i,
                           f"10.{i % 255}.{i // 255 % 255}.{i % 7}", 443, "TCP",
                           "ESTABLISHED" if i % 5 else "TIME_WAIT", "IPv4")
            for i in range(n)
        ]

    def snapshot(self) -> ConnectionSnapshot:
        return ConnectionSnapshot(self._items)


def test_large_connection_table_is_fast(qtbot: Any) -> None:
    page = ConnectionsPage(ManyConnections(3000))
    qtbot.addWidget(page)
    t0 = time.perf_counter()
    page._on_loaded(page._provider.snapshot())
    fill = time.perf_counter() - t0
    assert page.table.rowCount() == 3000
    t0 = time.perf_counter()
    page.search.setText("proc7")
    search = time.perf_counter() - t0
    print(f"\nPERF connections fill={fill:.3f} search={search:.3f}")
    assert fill < 2.0 and search < 1.0, (fill, search)


def test_large_event_log_filters_fast(qtbot: Any) -> None:
    now = datetime.now()
    kinds = list(EventKind)

    class Many:
        connection_events = True
        note = ""

        def events(self) -> list[SecurityEvent]:
            return [SecurityEvent(i, now - timedelta(minutes=i), kinds[i % 5], f"olay {i}",
                                  "203.0.113.45", "192.168.1.24:22", "TCP")
                    for i in range(10000)]

        def record(self, *a: Any) -> None:
            pass

    page = EventsPage(Many())
    qtbot.addWidget(page)
    page.range.setCurrentIndex(3)
    t0 = time.perf_counter()
    page._on_loaded(page._provider.events())
    load = time.perf_counter() - t0
    t0 = time.perf_counter()
    page.chips.set_value(1)
    chip = time.perf_counter() - t0
    assert page.table.rowCount() == 2000
    print(f"\nPERF events load={load:.3f} chip={chip:.3f}")
    assert load < 3.0 and chip < 1.5, (load, chip)


def test_chart_redraw_is_cheap(qtbot: Any) -> None:
    class Src:
        n = 0

        def read(self) -> tuple[int, int]:
            self.n += 1
            return self.n * 1000, self.n * 5000

    sampler = TrafficSampler(Src())
    chart = TrafficChart(sampler)
    qtbot.addWidget(chart)
    chart.range_select.setCurrentIndex(1)
    for _ in range(300):
        sampler.tick()
    t0 = time.perf_counter()
    for _ in range(100):
        sampler.tick()
    per_tick = (time.perf_counter() - t0) / 100
    print(f"\nPERF chart tick={per_tick*1000:.2f}ms")
    assert per_tick < 0.01, per_tick


def test_timers_stop_when_pages_hidden(qtbot: Any) -> None:
    w = demo_window("linux")
    qtbot.addWidget(w)
    w.show()
    w.navigate("dashboard")
    qtbot.wait(30)
    assert w.dashboard.sampler.running
    w.navigate("monitor")
    qtbot.wait(30)
    assert not w.dashboard.sampler.running and w.monitor_page.sampler.running
    w.navigate("connections")
    qtbot.wait(30)
    assert not w.monitor_page.sampler.running and w.connections_page._timer.isActive()
    w.navigate("about")
    qtbot.wait(30)
    assert not w.connections_page._timer.isActive()
    assert not w.monitor_page._timer.isActive()


def test_demo_apps_provider_unchanged_by_tests() -> None:
    first = DemoApplicationsProvider("windows").applications()
    assert DemoApplicationsProvider("windows").applications() == first
    assert len(first) == 8
