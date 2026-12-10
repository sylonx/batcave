"""Phase 4: ConnectionMonitor (sahte psutil verisi) ve Active Connections sayfası."""

from __future__ import annotations

import socket
import time
from collections import namedtuple
from typing import Any

import pytest

from batcave.models.connection import ip_sort_key, normalize_ip
from batcave.services.connection_monitor import HIDDEN_PROCESS, ConnectionMonitor

Addr = namedtuple("Addr", "ip port")
Conn = namedtuple("Conn", "fd family type laddr raddr status pid")


def _tcp(lip: str, lport: int, rip: str = "", rport: int = 0, status: str = "ESTABLISHED",
         pid: int | None = 100, v6: bool = False) -> Conn:
    return Conn(-1, socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_STREAM,
                Addr(lip, lport), Addr(rip, rport) if rip else (), status, pid)


def _udp(lip: str, lport: int, pid: int | None = 200) -> Conn:
    return Conn(-1, socket.AF_INET, socket.SOCK_DGRAM, Addr(lip, lport), (), "NONE", pid)


class Procs:
    def __init__(self, table: dict[int, tuple[str, str]]) -> None:
        self.table = table
        self.calls: list[int] = []

    def __call__(self, pid: int) -> tuple[str, str]:
        self.calls.append(pid)
        return self.table.get(pid, ("", ""))


def test_snapshot_fields_and_counts() -> None:
    raw = [_tcp("192.168.1.5", 51000, "140.82.121.4", 443),
           _tcp("0.0.0.0", 22, status="LISTEN", pid=7),  # noqa: S104
           _udp("127.0.0.53", 53),
           _tcp("::ffff:10.0.0.2", 8080, "::ffff:10.0.0.9", 40000, v6=True)]
    procs = Procs({100: ("firefox", "/usr/bin/firefox"), 7: ("sshd", "/usr/sbin/sshd"),
                   200: ("resolved", "")})
    snap = ConnectionMonitor(lambda: raw, procs).snapshot()
    c = snap.connections
    assert (c[0].process, c[0].pid, c[0].local_ip, c[0].local_port, c[0].remote_ip,
            c[0].remote_port, c[0].protocol, c[0].state) == (
        "firefox", 100, "192.168.1.5", 51000, "140.82.121.4", 443, "TCP", "ESTABLISHED")
    assert c[1].remote_ip == "" and c[1].remote_port is None and c[1].state == "LISTEN"
    assert c[2].protocol == "UDP" and c[2].state == "NONE"
    assert c[3].family == "IPv6" and c[3].remote_ip == "10.0.0.9"   # IPv4-mapped çözülür
    assert snap.counts["ESTABLISHED"] == 2 and snap.counts["TCP"] == 3
    assert snap.hidden == 0 and snap.note == ""
    assert procs.calls.count(100) == 1                               # önbellek


def test_hidden_processes_are_reported_not_invented() -> None:
    raw = [_tcp("10.0.0.1", 1000, "10.0.0.2", 443, pid=None),
           _tcp("10.0.0.1", 1001, "10.0.0.2", 443, pid=55)]
    snap = ConnectionMonitor(lambda: raw, Procs({})).snapshot()
    assert [c.process for c in snap.connections] == [HIDDEN_PROCESS, HIDDEN_PROCESS]
    assert snap.connections[0].pid is None
    assert snap.hidden == 2 and "2 bağlantının süreç bilgisi gizli" in snap.note


def test_process_cache_drops_disappeared_pids() -> None:
    rounds = [[_tcp("10.0.0.1", 1, "10.0.0.2", 2, pid=9)], [],
              [_tcp("10.0.0.1", 1, "10.0.0.2", 2, pid=9)]]
    procs = Procs({9: ("a", "")})
    mon = ConnectionMonitor(lambda: rounds.pop(0), procs)
    for _ in range(3):
        mon.snapshot()
    assert procs.calls == [9, 9]          # PID kaybolunca önbellekten düşer


def test_access_denied_is_reported() -> None:
    def denied() -> list[Any]:
        raise PermissionError("no")

    snap = ConnectionMonitor(denied, Procs({})).snapshot()
    assert snap.connections == [] and "izin vermedi" in snap.note


def test_other_errors_are_not_swallowed() -> None:
    def broken() -> list[Any]:
        raise OSError("boom")

    with pytest.raises(OSError):
        ConnectionMonitor(broken, Procs({})).snapshot()


def test_real_psutil_snapshot_runs() -> None:
    snap = ConnectionMonitor().snapshot()
    assert isinstance(snap.connections, list)


def test_ip_helpers() -> None:
    assert normalize_ip("::ffff:192.0.2.1") == "192.0.2.1"
    assert normalize_ip("fe80::1%eth0") == "fe80::1%eth0"
    assert normalize_ip("") == ""
    ips = ["10.0.0.10", "", "2001:db8::1", "10.0.0.2", "9.9.9.9"]
    assert sorted(ips, key=ip_sort_key) == ["9.9.9.9", "10.0.0.2", "10.0.0.10",
                                            "2001:db8::1", ""]


# ---- Sayfa ------------------------------------------------------------------------------

pytest.importorskip("PySide6")


class _Provider:
    def __init__(self, snaps: list[Any], delay: float = 0.0) -> None:
        self.snaps = snaps
        self.delay = delay

    def snapshot(self) -> Any:
        if self.delay:
            time.sleep(self.delay)
        return self.snaps[0] if len(self.snaps) == 1 else self.snaps.pop(0)


def _snap(raw: list[Conn]) -> Any:
    return ConnectionMonitor(lambda: raw, Procs({100: ("firefox", ""), 7: ("sshd", ""),
                                                  200: ("dns", "")})).snapshot()


def _page(qtbot: Any, provider: Any) -> Any:
    from batcave.gui.pages.connections import ConnectionsPage

    page = ConnectionsPage(provider)
    qtbot.addWidget(page)
    page.refresh()
    qtbot.waitUntil(lambda: page.table.rowCount() > 0, timeout=3000)
    return page


def _column(page: Any, name: str) -> list[str]:
    from batcave.gui.pages.connections import COLUMNS

    col = COLUMNS.index(name)
    return [page.table.item(r, col).text() for r in range(page.table.rowCount())]


def test_page_shows_separate_ip_and_port_columns(qtbot: Any) -> None:
    from batcave.gui.pages.connections import COLUMNS

    assert set(COLUMNS) == {"Süreç", "PID", "Yerel IP", "Yerel port", "Uzak IP", "Uzak port",
                            "Protokol", "Durum"}
    page = _page(qtbot, _Provider([_snap([_tcp("192.168.1.5", 51000, "140.82.121.4", 443)])]))
    row = {name: page.table.item(0, c).text() for c, name in enumerate(COLUMNS)}
    assert row == {"Süreç": "firefox", "PID": "100", "Yerel IP": "192.168.1.5",
                   "Yerel port": "51000", "Uzak IP": "140.82.121.4", "Uzak port": "443",
                   "Protokol": "TCP", "Durum": "Kurulu"}


def test_page_sorts_ports_and_ips_numerically(qtbot: Any) -> None:
    from batcave.gui.pages.connections import COLUMNS

    raw = [_tcp("10.0.0.1", 9000, "10.0.0.10", 8080), _tcp("10.0.0.1", 80, "10.0.0.2", 443),
           _tcp("0.0.0.0", 22, status="LISTEN", pid=7)]  # noqa: S104
    page = _page(qtbot, _Provider([_snap(raw)]))
    from PySide6.QtCore import Qt

    page.table.sortItems(COLUMNS.index("Uzak port"), Qt.SortOrder.AscendingOrder)
    assert _column(page, "Uzak port") == ["443", "8080", "-"]
    page.table.sortItems(COLUMNS.index("Uzak IP"), Qt.SortOrder.AscendingOrder)
    assert _column(page, "Uzak IP") == ["10.0.0.2", "10.0.0.10", "-"]
    page.table.sortItems(COLUMNS.index("Yerel port"), Qt.SortOrder.DescendingOrder)
    assert _column(page, "Yerel port") == ["9000", "80", "22"]


def test_page_family_filter_and_search_by_state(qtbot: Any) -> None:
    raw = [_tcp("10.0.0.1", 1, "10.0.0.2", 2), _tcp("2001:db8::1", 1, "2001:db8::2", 2, v6=True),
           _tcp("0.0.0.0", 22, status="LISTEN", pid=7)]  # noqa: S104
    page = _page(qtbot, _Provider([_snap(raw)]))
    page.family_filter.setCurrentIndex(2)
    assert [c.family for c in page.visible_items()] == ["IPv6"]
    page.family_filter.setCurrentIndex(0)
    page.search.setText("dinliyor")
    assert [c.process for c in page.visible_items()] == ["sshd"]


def test_selection_and_sort_survive_refresh(qtbot: Any) -> None:
    from PySide6.QtCore import Qt

    from batcave.gui.pages.connections import COLUMNS

    a = [_tcp("10.0.0.1", 1, "10.0.0.2", 443), _tcp("10.0.0.1", 2, "10.0.0.3", 80, pid=7)]
    b = [*a, _tcp("10.0.0.1", 3, "10.0.0.4", 22, pid=200)]
    page = _page(qtbot, _Provider([_snap(a), _snap(b)]))
    page.table.sortItems(COLUMNS.index("Uzak port"), Qt.SortOrder.AscendingOrder)
    page.table.selectRow(1)
    key = page.table.selected_key()
    page.refresh()
    qtbot.waitUntil(lambda: page.table.rowCount() == 3, timeout=3000)
    assert page.table.selected_key() == key
    assert _column(page, "Uzak port") == ["22", "80", "443"]


def test_slow_snapshot_does_not_block_gui(qtbot: Any) -> None:
    from batcave.gui.pages.connections import ConnectionsPage

    page = ConnectionsPage(_Provider([_snap([_tcp("10.0.0.1", 1, "10.0.0.2", 2)])], delay=0.6))
    qtbot.addWidget(page)
    t0 = time.perf_counter()
    page.refresh()
    page.refresh()                       # devam eden işin üstüne ikinci iş başlatılmaz
    assert time.perf_counter() - t0 < 0.2
    assert not page.refresh_button.isEnabled()
    qtbot.waitUntil(lambda: page.table.rowCount() == 1, timeout=3000)
    assert page.refresh_button.isEnabled()


def test_large_list_fills_quickly(qtbot: Any) -> None:
    raw = [_tcp(f"10.0.{i // 250}.{i % 250}", 1024 + i, f"198.51.100.{i % 250}",
                443, pid=100) for i in range(3000)]
    page = _page(qtbot, _Provider([_snap(raw)]))
    t0 = time.perf_counter()
    page.search.setText("198.51.100.7")
    page.search.setText("")
    assert page.table.rowCount() == 3000
    assert time.perf_counter() - t0 < 4.0
