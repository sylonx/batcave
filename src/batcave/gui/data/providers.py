"""Tüm sayfa saglayicilarini bir arada tasiyan paket (MainWindow'a tek parametre)."""

from __future__ import annotations

from dataclasses import dataclass

from batcave.gui.data.applications import ApplicationsProvider, LiveApplicationsProvider
from batcave.gui.data.connections import ConnectionsProvider, PsutilConnectionsProvider
from batcave.gui.data.dashboard import DashboardProvider, LiveDashboardProvider
from batcave.gui.data.events import EventsProvider, LogManagerEventsProvider
from batcave.gui.data.monitor import MonitorProvider, PsutilMonitorProvider
from batcave.gui.data.rules import ManagerRulesProvider, RulesProvider
from batcave.gui.data.settings import ManagerSettingsProvider, SettingsProvider
from batcave.services.autostart import Autostart
from batcave.services.connection_log import ConnectionLogImporter
from batcave.services.firewall_manager import FirewallManager
from batcave.services.log_manager import LogManager
from batcave.services.settings_manager import SettingsManager


@dataclass(slots=True)
class PageProviders:
    dashboard: DashboardProvider
    rules: RulesProvider
    connections: ConnectionsProvider
    applications: ApplicationsProvider
    events: EventsProvider
    monitor: MonitorProvider
    settings: SettingsProvider

    @classmethod
    def live(cls, manager: FirewallManager, settings: SettingsManager | None = None,
             log_manager: LogManager | None = None,
             dashboard: DashboardProvider | None = None,
             autostart: Autostart | None = None,
             autostart_all_users: Autostart | None = None) -> PageProviders:
        """Gerçek veriler. Okumalar yetkisizdir; yazmalar mevcut servislerden gecer."""
        connections = PsutilConnectionsProvider()
        return cls(
            dashboard=dashboard or LiveDashboardProvider(manager),
            rules=ManagerRulesProvider(manager),
            connections=connections,
            applications=LiveApplicationsProvider(manager),
            events=LogManagerEventsProvider(
                log_manager,
                connection_log=(ConnectionLogImporter(manager, log_manager)
                                if log_manager is not None else None)),
            monitor=PsutilMonitorProvider(log_manager, connections),
            settings=ManagerSettingsProvider(settings, autostart, autostart_all_users),
        )
