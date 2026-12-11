"""Güvenlik/sistem olayı modeli (GUI ve platformdan bağımsız)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class EventCategory(StrEnum):
    """Olay kategorileri. Değerler veritabanında saklanır; değiştirmeyin."""

    BLOCKED = "blocked_connection"
    ALLOWED = "allowed_connection"
    RULE_CHANGE = "rule_change"
    FIREWALL_STATUS = "firewall_status"
    APPLICATION = "application"
    SYSTEM = "system"


@dataclass(frozen=True, slots=True)
class EventRecord:
    """Kaydedilecek (veya kayıttan okunan) olay. ``time`` saat dilimi bilgili (UTC) olmalı."""

    time: datetime
    category: EventCategory
    message: str
    action: str = ""
    source: str = ""
    destination: str = ""
    port: int | None = None
    protocol: str = ""
    process: str = ""
    rule: str = ""
    detail: str = ""
    fingerprint: str | None = None
    id: int = 0


def fingerprint(*parts: object) -> str:
    raw = "\x1f".join(str(p) for p in parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
