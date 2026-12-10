"""Backend olmadan tam arayüz onizlemesi (ornek verilerle).

    python -m batcave.gui.demo                 # Linux gorunumu
    python -m batcave.gui.demo --platform windows

Gerçek firewall'a, pkexec/UAC'ye veya sisteme HİÇBİR cagri yapmaz. Yalnızca
tasarimi gelistirmek ve test etmek içindir.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from datetime import timedelta
from typing import Any

from batcave.backends.base import FirewallBackend
from batcave.backends.linux import LinuxFirewallBackend
from batcave.backends.windows import WindowsFirewallBackend
from batcave.core.errors import RuleNotFoundError, ValidationError
from batcave.core.platform_info import OSFamily, detect_platform
from batcave.core.validation import new_rule_id
from batcave.i18n import tr
from batcave.models.firewall import (
    Action,
    BackendAvailability,
    CapabilityInfo,
    Direction,
    FirewallRule,
    FirewallStatus,
    ProfileStatus,
    Protocol,
    WriteResult,
)
from batcave.services.elevation import ElevationResult, ElevationService
from batcave.services.firewall_manager import FirewallManager
from batcave.services.rule_store import utc_now


def sample_rules() -> list[FirewallRule]:
    return [
        FirewallRule(tr("SSH sadece LAN"), Direction.INBOUND, Action.ALLOW, Protocol.TCP,
                     local_ports="22", source="192.168.1.0/24", id="a1b2c3d4e5f6",
                     managed=True, description=tr("Yerel ağdan SSH")),
        FirewallRule(tr("Telnet engelle"), Direction.OUTBOUND, Action.BLOCK, Protocol.TCP,
                     remote_ports="23", id="0f1e2d3c4b5a", managed=True),
        FirewallRule(tr("Şüpheli ağ"), Direction.INBOUND, Action.BLOCK, Protocol.ANY,
                     source="203.0.113.0/24", id="9a8b7c6d5e4f", managed=True, enabled=False),
        FirewallRule(tr("Core Networking - DNS (UDP-Out)"), Direction.OUTBOUND, Action.ALLOW,
                     Protocol.UDP, remote_ports="53"),
        FirewallRule(tr("ip filter/INPUT #4"), Direction.INBOUND, Action.ALLOW, Protocol.OTHER,
                     description=tr("ct state established,related accept")),
        FirewallRule(tr("Web sunucusu"), Direction.INBOUND, Action.ALLOW, Protocol.TCP,
                     local_ports="80,443", id="1c2d3e4f5a6b", managed=True),
        FirewallRule(tr("Core Networking - DHCP (UDP-In)"), Direction.INBOUND, Action.ALLOW,
                     Protocol.UDP, local_ports="68", remote_ports="67"),
        FirewallRule(tr("Remote Desktop - User Mode (TCP-In)"), Direction.INBOUND, Action.ALLOW,
                     Protocol.TCP, local_ports="3389", enabled=False),
        FirewallRule(tr("Veritabanı yalnızca yerel"), Direction.INBOUND, Action.BLOCK,
                     Protocol.TCP, local_ports="5432", source="0.0.0.0/0",
                     id="7e8f9a0b1c2d", managed=True),
        FirewallRule(tr("NTP saat eşitleme"), Direction.OUTBOUND, Action.ALLOW, Protocol.UDP,
                     remote_ports="123", destination="162.159.200.1", id="3f4e5d6c7b8a",
                     managed=True),
        FirewallRule("mDNS", Direction.INBOUND, Action.ALLOW, Protocol.UDP,
                     local_ports="5353", destination="224.0.0.251"),
    ]


class DemoBackend(FirewallBackend):
    """Ornek veri donduren backend. Yazma islemleri bellekte kalır."""

    def __init__(self, real: FirewallBackend) -> None:
        super().__init__(executor=None)
        self._real = real
        self.display_name = real.display_name
        self.platform_key = real.platform_key
        self.native_disable = real.native_disable
        self.per_rule_logging = real.per_rule_logging
        self.boot_hook = False
        # nftables gibi: devre dışı Batcave kuralı firewall'da durmaz (kayıtta saklanır).
        self._rules = [r for r in sample_rules()
                       if real.native_disable or r.enabled or not r.managed]

    def check_availability(self) -> BackendAvailability:
        return BackendAvailability(True, "", {"demo": "evet"})

    def capabilities(self) -> Sequence[CapabilityInfo]:
        return self._real.capabilities()

    def snapshot(self) -> tuple[FirewallStatus, list[FirewallRule]]:
        profiles = []
        if self.platform_key == "windows":
            profiles = [
                ProfileStatus(tr("Etki alanı"), True, False, Action.BLOCK, Action.ALLOW),
                ProfileStatus(tr("Özel"), True, True, Action.BLOCK, Action.ALLOW),
                ProfileStatus(tr("Ortak"), True, False, Action.BLOCK, Action.ALLOW),
            ]
        status = FirewallStatus(True, tr("Demo verisi"), profiles, {"mod": "demo"},
                                managed_rule_count=sum(r.managed for r in self._rules),
                                total_rule_count=len(self._rules))
        return status, list(self._rules)

    # Yazma islemleri yalnizca bellekte (gercek firewall'a dokunmaz).
    def needs_boot_hook(self, rule: FirewallRule) -> bool:
        return self._real.needs_boot_hook(rule)

    def boot_hook_installed(self) -> bool | None:
        return self.boot_hook

    def add_rule(self, rule: FirewallRule, reuse_id: str | None = None,
                 boot_hook: bool = False) -> WriteResult:
        rule = self._prepare(rule)
        if not rule.enabled and not self.native_disable:
            raise ValidationError(tr("nftables'ta devre dışı kural kavramı yok (demo)."))
        if reuse_id is not None and any(r.id == reuse_id for r in self._rules):
            raise ValidationError(tr("Kimlik zaten kullanılıyor: {reuse_id}", reuse_id=reuse_id))
        rule.id = reuse_id or new_rule_id()
        rule.managed = True
        self._rules.append(rule)
        return WriteResult(rule.id, self._hook(boot_hook))

    def _hook(self, requested: bool) -> str:
        """Bellekte açılış servisi/görevi (gerçek sisteme dokunmaz)."""
        if requested and not self.boot_hook:
            self.boot_hook = True
            return "installed"
        return "synced" if self.boot_hook else "absent"

    def update_rule(self, rule_id: str, rule: FirewallRule,
                    boot_hook: bool = False) -> WriteResult:
        rule = self._prepare(rule)
        if not rule.enabled and not self.native_disable:
            raise ValidationError(tr("nftables'ta devre dışı kural kavramı yok (demo)."))
        for i, r in enumerate(self._rules):
            if r.id == rule_id and r.managed:
                rule.id, rule.managed = rule_id, True
                self._rules[i] = rule
                return WriteResult(rule_id, self._hook(boot_hook))
        raise RuleNotFoundError(tr("Batcave kuralı bulunamadı: {rule_id}", rule_id=rule_id))

    def remove_rule(self, rule_id: str) -> None:
        before = len(self._rules)
        self._rules = [r for r in self._rules if not (r.id == rule_id and r.managed)]
        if len(self._rules) == before:
            raise RuleNotFoundError(tr("Batcave kuralı bulunamadı: {rule_id}", rule_id=rule_id))

    def uninstall_boot_hook(self) -> bool:
        was, self.boot_hook = self.boot_hook, False
        return was

    def replace_managed(self, rules: Sequence[FirewallRule],
                        boot_hook: bool = False) -> WriteResult:
        prepared = []
        for rule in rules:
            rid = rule.id
            checked = self._prepare(rule)
            checked.id, checked.managed = rid, True
            prepared.append(checked)
        self._rules = [r for r in self._rules if not r.managed] + prepared
        return WriteResult("", self._hook(boot_hook))

    def remove_all_managed(self) -> object:
        removed = sum(r.managed for r in self._rules)
        self._rules = [r for r in self._rules if not r.managed]
        return removed


class DemoElevation(ElevationService):
    def __init__(self) -> None:
        super().__init__(OSFamily.LINUX)

    def is_supported(self) -> tuple[bool, str]:
        return True, tr("Demo (yetki istenmez)")

    def run(self, operation: str, params: dict[str, Any] | None = None) -> ElevationResult:
        return ElevationResult(True, {"privilege": "demo"})


def demo_manager(platform: str = "linux") -> FirewallManager:
    info = detect_platform("win32" if platform == "windows" else "linux")
    real: FirewallBackend = (WindowsFirewallBackend() if platform == "windows"
                             else LinuxFirewallBackend(lambda: None))
    manager = FirewallManager(info, DemoBackend(real), DemoElevation())
    # Ornek Batcave kurallarini kayda al (nftables'ta devre disi olanlar yalnizca kayitta).
    now = utc_now()
    for age, rule in enumerate(r for r in sample_rules() if r.managed):
        assert rule.id is not None
        rule.extra = {}
        manager.rules.store.save(rule, now=now - timedelta(days=age * 3 + 1))
    return manager


def seed_notifications(window: Any) -> None:
    from batcave.gui.themes import Status

    nc = window.notifications
    nc.notify(tr("Firewall aktif"), tr("Tüm profiller açık."), Status.SUCCESS, toast=False)
    nc.notify(tr("Kural eklendi"), tr("SSH sadece LAN"), Status.SUCCESS, toast=False)
    nc.notify(tr("Yetki gerekli"), tr("Kuralları okumak için parola istenecek."), Status.WARNING,
              toast=False)


def demo_providers(manager: FirewallManager, platform: str = "linux") -> Any:
    """Tüm sayfalar için ornek veri saglayicilari (sisteme hiçbir yazma yapmaz)."""
    from batcave.gui.data.applications import DemoApplicationsProvider
    from batcave.gui.data.connections import DemoConnectionsProvider
    from batcave.gui.data.dashboard import DemoDashboardProvider
    from batcave.gui.data.events import DemoEventsProvider
    from batcave.gui.data.monitor import DemoMonitorProvider
    from batcave.gui.data.providers import PageProviders
    from batcave.gui.data.rules import ManagerRulesProvider
    from batcave.gui.data.settings import ManagerSettingsProvider

    return PageProviders(
        dashboard=DemoDashboardProvider(manager),
        rules=ManagerRulesProvider(manager, requires_prompt=False),
        connections=DemoConnectionsProvider(),
        applications=DemoApplicationsProvider(platform, manager),
        events=DemoEventsProvider(platform=platform),
        monitor=DemoMonitorProvider(),
        settings=ManagerSettingsProvider(None),
    )


def demo_window(platform: str = "linux") -> Any:
    from batcave.gui.main_window import MainWindow

    manager = demo_manager(platform)
    return MainWindow(manager, providers=demo_providers(manager, platform))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="batcave-demo")
    parser.add_argument("--platform", choices=["linux", "windows"], default="linux")
    ns = parser.parse_args(argv)

    from PySide6.QtWidgets import QApplication

    from batcave.gui.themes import apply_theme, configure_qt

    configure_qt()
    app = QApplication(sys.argv[:1])
    apply_theme(app)
    from batcave.gui.branding import app_icon

    app.setWindowIcon(app_icon())
    window = demo_window(ns.platform)
    seed_notifications(window)
    window.show()
    return int(app.exec())


if __name__ == "__main__":
    raise SystemExit(main())
