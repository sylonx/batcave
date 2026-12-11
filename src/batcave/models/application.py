"""Uygulama (çalıştırılabilir dosya) ve ağ erişimi modeli."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class AppAccess(StrEnum):
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    NO_RULE = "no_rule"


@dataclass(frozen=True, slots=True)
class AppInfo:
    name: str
    path: str
    access: AppAccess
    rules: list[str] = field(default_factory=list)
    connections: int = 0
    managed: bool = False
    running: int = 0
    system_block: bool = False

    @property
    def rule_text(self) -> str:
        if not self.rules:
            return "-"
        head = self.rules[0]
        return head if len(self.rules) == 1 else f"{head} (+{len(self.rules) - 1})"


@dataclass(frozen=True, slots=True)
class AccessResult:
    added: list[str]
    removed: list[str]
    warnings: list[str] = field(default_factory=list)
