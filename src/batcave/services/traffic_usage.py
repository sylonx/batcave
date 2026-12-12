"""Günlük trafik kullanımı ve ani trafik uyarısı.

Sayaçlar işletim sisteminin arayüz toplamlarından (psutil) okunur; yalnızca Batcave
çalışırken geçen trafik sayılır. Geri dönüş (loopback) arayüzleri dahil edilmez.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta

from batcave.services.database_manager import DatabaseManager

MAX_DAYS = 400


@dataclass(frozen=True, slots=True)
class DailyUsage:
    day: date
    sent: int
    recv: int

    @property
    def total(self) -> int:
        return self.sent + self.recv


def is_loopback(name: str) -> bool:
    low = name.lower()
    return low == "lo" or low.startswith(("lo:", "loopback"))


class UsageStore:
    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def add(self, day: date, sent: int, recv: int) -> None:
        if sent < 0 or recv < 0:
            raise ValueError("negatif kullanım")
        if not sent and not recv:
            return
        with self._db.connect() as conn:
            conn.execute(
                "INSERT INTO traffic_usage (day, sent, recv) VALUES (?, ?, ?) "
                "ON CONFLICT(day) DO UPDATE SET sent = sent + excluded.sent, "
                "recv = recv + excluded.recv", (day.isoformat(), int(sent), int(recv)))
            conn.execute("DELETE FROM traffic_usage WHERE day < ?",
                         ((day - timedelta(days=MAX_DAYS)).isoformat(),))

    def days(self, count: int, today: date) -> list[DailyUsage]:
        """Son ``count`` gün, eski günden bugüne; kaydı olmayan gün 0."""
        count = max(1, min(int(count), MAX_DAYS))
        first = today - timedelta(days=count - 1)
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT day, sent, recv FROM traffic_usage WHERE day >= ? AND day <= ?",
                (first.isoformat(), today.isoformat())).fetchall()
        found = {}
        for r in rows:
            try:
                found[date.fromisoformat(r["day"])] = (int(r["sent"]), int(r["recv"]))
            except ValueError:
                continue
        out = []
        for i in range(count):
            d = first + timedelta(days=i)
            sent, recv = found.get(d, (0, 0))
            out.append(DailyUsage(d, sent, recv))
        return out


class UsageRecorder:
    """Ardışık sayaç okumalarından farkı hesaplar; sayaç sıfırlanırsa yeni değer fark sayılır."""

    def __init__(self) -> None:
        self._last: tuple[int, int] | None = None

    def delta(self, sent: int, recv: int) -> tuple[int, int]:
        last, self._last = self._last, (sent, recv)
        if last is None:
            return 0, 0
        ds = sent - last[0] if sent >= last[0] else sent
        dr = recv - last[1] if recv >= last[1] else recv
        return ds, dr


@dataclass(frozen=True, slots=True)
class SpikeAlert:
    up_bps: float
    down_bps: float
    threshold_bps: float


class TrafficWatch:
    """Hız eşiği ``sustain`` ardışık ölçüm boyunca aşılırsa bir kez uyarır, sonra
    ``cooldown`` saniye susar. Eşik 0 ise kapalıdır."""

    def __init__(self, threshold_mbps: int = 0, sustain: int = 3,
                 cooldown: float = 300.0) -> None:
        self.threshold_mbps = threshold_mbps
        self.sustain = max(1, sustain)
        self.cooldown = cooldown
        self._last: tuple[int, int, float] | None = None
        self._over = 0
        self._quiet_until = 0.0

    @property
    def threshold_bps(self) -> float:
        return self.threshold_mbps * 1_000_000 / 8

    def set_threshold(self, mbps: int) -> None:
        if mbps != self.threshold_mbps:
            self.threshold_mbps = max(0, int(mbps))
            self._over = 0

    def update(self, sent: int, recv: int, now: float) -> SpikeAlert | None:
        last, self._last = self._last, (sent, recv, now)
        if last is None or now <= last[2]:
            return None
        seconds = now - last[2]
        up = max(0, sent - last[0]) / seconds
        down = max(0, recv - last[1]) / seconds
        if self.threshold_mbps <= 0:
            self._over = 0
            return None
        limit = self.threshold_bps
        self._over = self._over + 1 if max(up, down) > limit else 0
        if self._over < self.sustain or now < self._quiet_until:
            return None
        self._over = 0
        self._quiet_until = now + self.cooldown
        return SpikeAlert(up, down, limit)
