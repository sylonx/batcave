"""Ağ İzleme geliştirmeleri: engellenen bağlantı özeti, bağlantı sayıları, günlük kullanım,
hata sayaçları, ani trafik uyarısı, gecikme, paket/sn ve CSV dışa aktarma."""

from __future__ import annotations

import csv
import subprocess
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("PySide6")

from batcave.gui.components.charts import format_packet_rate  # noqa: E402
from batcave.gui.data.monitor import (  # noqa: E402
    DemoMonitorProvider,
    PsutilMonitorProvider,
    summarize_blocked,
    summarize_talkers,
)
from batcave.gui.demo import demo_window  # noqa: E402
from batcave.gui.pages.monitor import MonitorPage, latency_status  # noqa: E402
from batcave.gui.themes import Status  # noqa: E402
from batcave.i18n import tr  # noqa: E402
from batcave.models.connection import ConnectionInfo, ConnectionSnapshot  # noqa: E402
from batcave.models.event import EventCategory, EventRecord  # noqa: E402
from batcave.services import latency  # noqa: E402
from batcave.services.database_manager import MEMORY, DatabaseManager  # noqa: E402
from batcave.services.latency import LatencyResult  # noqa: E402
from batcave.services.log_manager import BlockedHit, LogManager  # noqa: E402
from batcave.services.settings_manager import Settings  # noqa: E402
from batcave.services.traffic_usage import (  # noqa: E402
    TrafficWatch,
    UsageRecorder,
    UsageStore,
    is_loopback,
)

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)


def _db() -> DatabaseManager:
    db = DatabaseManager(MEMORY)
    db.initialize()
    return db


def test_blocked_summary_buckets_and_remote_side() -> None:
    hits = [
        BlockedHit(NOW - timedelta(seconds=30), "203.0.113.5", "192.168.1.2", 22, "tcp"),
        BlockedHit(NOW - timedelta(seconds=90), "203.0.113.5", "192.168.1.2", 22, "tcp"),
        BlockedHit(NOW - timedelta(seconds=95), "192.168.1.2", "198.51.100.9", 443, "TCP"),
        BlockedHit(NOW - timedelta(hours=2), "203.0.113.77", "192.168.1.2", 23, "TCP"),
    ]
    s = summarize_blocked(hits, NOW, 3600, 60, {"192.168.1.2"})
    assert len(s.buckets) == 60 and s.bucket_seconds == 60
    assert s.total == 3 and sum(s.buckets) == 3
    assert s.buckets[-1] == 1 and s.buckets[-2] == 2
    assert s.top_addresses == [("203.0.113.5", 2), ("198.51.100.9", 1)]
    assert s.top_ports == [("22/TCP", 2), ("443/TCP", 1)]
    day = summarize_blocked(hits, NOW, 86_400, 3600, {"192.168.1.2"})
    assert len(day.buckets) == 24 and day.total == 4


def test_talkers_count_remote_connections_only() -> None:
    conns = [
        ConnectionInfo("firefox", 10, "192.168.1.2", 50000, "140.82.121.4", 443, "TCP",
                       "ESTABLISHED", "IPv4"),
        ConnectionInfo("firefox", 10, "192.168.1.2", 50001, "140.82.121.4", 443, "TCP",
                       "ESTABLISHED", "IPv4"),
        ConnectionInfo("", 77, "192.168.1.2", 50002, "1.1.1.1", 53, "UDP", "NONE", "IPv4"),
        ConnectionInfo("", None, "192.168.1.2", 50003, "8.8.8.8", 53, "UDP", "NONE", "IPv4"),
        ConnectionInfo("sshd", 5, "0.0.0.0", 22, "", None, "TCP", "LISTEN", "IPv4"),  # noqa: S104
        ConnectionInfo("db", 6, "127.0.0.1", 40000, "127.0.0.1", 5432, "TCP", "ESTABLISHED",
                       "IPv4"),
    ]
    t = summarize_talkers(ConnectionSnapshot(conns, "gizli"))
    assert t.total == 4 and t.note == "gizli"
    assert t.processes[0] == ("firefox", 2)
    assert ("PID 77", 1) in t.processes and (tr("Bilinmiyor"), 1) in t.processes
    assert t.remotes[0] == ("140.82.121.4", 2)


def test_log_manager_blocked_since() -> None:
    db = _db()
    logs = LogManager(db)
    logs.add([
        EventRecord(NOW - timedelta(minutes=5), EventCategory.BLOCKED, "x", source="1.2.3.4",
                    destination="10.0.0.1", port=22, protocol="TCP", fingerprint="a"),
        EventRecord(NOW - timedelta(minutes=5), EventCategory.ALLOWED, "y", fingerprint="b"),
        EventRecord(NOW - timedelta(days=3), EventCategory.BLOCKED, "z", fingerprint="c"),
    ])
    hits = logs.blocked_since(NOW - timedelta(hours=1))
    assert hits == [BlockedHit(NOW - timedelta(minutes=5), "1.2.3.4", "10.0.0.1", 22, "TCP")]
    provider = PsutilMonitorProvider(logs)
    assert provider.blocked(3600, 60).total == 0


def test_usage_store_accumulates_and_fills_gaps() -> None:
    db = _db()
    store = UsageStore(db)
    today = date(2026, 12, 12)
    store.add(today, 100, 1000)
    store.add(today, 50, 500)
    store.add(today - timedelta(days=2), 1, 2)
    store.add(today - timedelta(days=1), 0, 0)
    days = store.days(3, today)
    assert [(d.day, d.sent, d.recv) for d in days] == [
        (today - timedelta(days=2), 1, 2), (today - timedelta(days=1), 0, 0),
        (today, 150, 1500)]
    assert days[-1].total == 1650
    with pytest.raises(ValueError):
        store.add(today, -1, 0)
    store.add(today + timedelta(days=500), 1, 1)
    assert store.days(1, today)[0].sent == 0


def test_usage_recorder_handles_counter_reset() -> None:
    r = UsageRecorder()
    assert r.delta(1000, 5000) == (0, 0)
    assert r.delta(1500, 5200) == (500, 200)
    assert r.delta(100, 50) == (100, 50)
    assert is_loopback("lo") and is_loopback("Loopback Pseudo-Interface 1")
    assert not is_loopback("eth0") and not is_loopback("wlo1")


def test_traffic_watch_sustain_and_cooldown() -> None:
    w = TrafficWatch(threshold_mbps=8, sustain=2, cooldown=60)
    fast = 2_000_000
    assert w.update(0, 0, 0.0) is None
    assert w.update(0, fast, 1.0) is None
    alert = w.update(0, 2 * fast, 2.0)
    assert alert is not None and alert.down_bps == fast and alert.threshold_bps == 1_000_000
    assert w.update(0, 3 * fast, 3.0) is None
    assert w.update(0, 4 * fast, 4.0) is None
    assert w.update(0, 4 * fast, 70.0) is None
    w.set_threshold(0)
    assert w.update(0, 10 * fast, 71.0) is None
    assert w.update(0, 20 * fast, 72.0) is None


def test_latency_validation_and_parsing(tmp_path: Path) -> None:
    assert latency.validate_target(" 1.1.1.1 ") == "1.1.1.1"
    for bad in ("1.1.1.1; rm -rf /", "-c", "example.com", "224.0.0.1", "0.0.0.0"):  # noqa: S104
        with pytest.raises(ValueError):
            latency.validate_target(bad)
    assert latency.ping_argv("/usr/bin/ping", "8.8.8.8") == [
        "/usr/bin/ping", "-n", "-c", "1", "-W", "2", "--", "8.8.8.8"]
    assert latency.parse_ping("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.4 ms") == 12.4
    assert latency.parse_ping("time<1 ms") == 1.0
    assert latency.parse_ping("100% packet loss") is None
    route = tmp_path / "route"
    route.write_text(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
        "wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\n"
        "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\n", encoding="ascii")
    assert latency.linux_gateway(route) == "192.168.1.1"
    assert latency.linux_gateway(tmp_path / "missing") == ""


def test_linux_ping_runs_fixed_argv() -> None:
    calls: list[list[str]] = []

    def runner(argv: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "time=3.25 ms", "")

    r = latency.linux_ping("9.9.9.9", "/usr/bin/ping", runner)
    assert r.ok and r.ms == 3.25 and calls[0][-1] == "9.9.9.9"
    bad = latency.linux_ping("$(reboot)", "/usr/bin/ping", runner)
    assert not bad.ok and len(calls) == 1
    assert latency.linux_ping("1.1.1.1", "", runner).error == tr("ping aracı bulunamadı")

    def silent(argv: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 1, "", "")

    assert latency.linux_ping("1.1.1.1", "/usr/bin/ping", silent).error == tr("Yanıt yok")

    def broken(argv: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(argv, 5)

    assert not latency.linux_ping("1.1.1.1", "/usr/bin/ping", broken).ok


def test_settings_validate_new_fields() -> None:
    Settings(traffic_alert_mbps=100, latency_target="8.8.8.8").validate()
    for bad in (Settings(traffic_alert_mbps=-1), Settings(traffic_alert_mbps=True),
                Settings(latency_target="10.0.0.1")):
        with pytest.raises(ValueError):
            bad.validate()


def test_monitor_page_shows_insights_and_exports(qtbot: Any, tmp_path: Path) -> None:
    page = MonitorPage(DemoMonitorProvider())
    qtbot.addWidget(page)
    page.refresh_interfaces()
    qtbot.waitUntil(lambda: page.interface.count() == 5, timeout=3000)
    rows = {page.table.item(r, 0).text(): r for r in range(page.table.rowCount())}
    assert page.table.item(rows["wlan0"], 10).text() == "37 / 0"
    assert page.table.item(rows["docker0"], 9).text() == "0 / 2"
    assert page.errors.value.text() == "2 / 37"
    page.refresh_insights()
    qtbot.waitUntil(lambda: page.top_addresses.rowCount() > 0, timeout=3000)
    assert page.blocked_chart.values and len(page.blocked_chart.values) == 60
    assert page.top_ports.rowCount() > 0 and page.top_processes.rowCount() > 0
    assert len(page.usage_chart.values) == 30 and page.today_usage.value.text() != "-"
    page.blocked_window.setCurrentIndex(1)
    qtbot.waitUntil(lambda: len(page.blocked_chart.values) == 24, timeout=3000)
    page.refresh_latency()
    qtbot.waitUntil(lambda: page.internet_ping.value.text().endswith("ms"), timeout=3000)
    assert page.internet_ping.caption.text() == "1.1.1.1"

    page.show()
    page.unit.set_value(1)
    assert page.packet_chart.isVisible() and not page.chart.isVisible()
    for _ in range(3):
        page.packet_sampler.tick()
        page.sampler.tick()
    assert page.download.caption.text() == format_packet_rate(float(page.packet_sampler.down[-1]))
    seen: list[str] = []
    page.notify.connect(lambda t, m, s: seen.append(t))
    out = tmp_path / "trafik.csv"
    assert page.export_to(out) == 2
    with out.open(encoding="utf-8-sig") as fh:
        rows = list(csv.reader(fh))
    assert rows[0][0] == tr("Zaman") and len(rows) == 3 and len(rows[1]) == 5
    assert seen == [tr("Trafik geçmişi dışa aktarıldı")]
    assert page.export_to(tmp_path / "yok" / "x.csv") == -1


def test_latency_status_levels() -> None:
    assert latency_status(LatencyResult("x", None, "e")) is Status.MUTED
    assert latency_status(LatencyResult("x", 10.0)) is Status.SUCCESS
    assert latency_status(LatencyResult("x", 90.0)) is Status.WARNING
    assert latency_status(LatencyResult("x", 400.0)) is Status.DANGER


def test_main_window_spike_alert_and_usage(qtbot: Any) -> None:
    w = demo_window("linux")
    qtbot.addWidget(w)
    w.usage_timer.stop()
    readings = iter([(0, 0), (0, 10_000_000), (0, 20_000_000), (0, 30_000_000)])
    w.providers.monitor.totals = lambda: next(readings)
    w.apply_preferences({**w._prefs, "traffic_alert_mbps": 10})
    assert w.traffic_watch.threshold_mbps == 10
    before = len(w.notifications.items)
    for t in range(4):
        w.sample_usage(now=float(t))
    assert w.notifications.items[0].title == tr("Ani trafik artışı")
    assert len(w.notifications.items) == before + 1
    assert w._usage_pending == (0, 30_000_000)
    today_before = w.providers.monitor.usage(1)[0].recv
    w.save_pending_usage()
    assert w.providers.monitor.usage(1)[0].recv == today_before + 30_000_000
    assert w._usage_pending == (0, 0)


def test_late_results_after_page_closed_are_ignored(qtbot: Any) -> None:
    import threading

    gate = threading.Event()

    class Slow(DemoMonitorProvider):
        def latency(self, internet_target: str) -> tuple[LatencyResult, LatencyResult]:
            gate.wait(5)
            return super().latency(internet_target)

    page = MonitorPage(Slow())
    page.refresh_latency()
    task = page._latency_task
    assert task is not None
    finished: list[object] = []
    task.signals.finished.connect(finished.append)
    page.deleteLater()
    qtbot.waitUntil(lambda: not __import__("shiboken6").isValid(page), timeout=3000)
    gate.set()
    qtbot.waitUntil(lambda: bool(finished), timeout=5000)
