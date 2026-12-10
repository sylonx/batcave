"""Ortak yonetim katmani: GUI yalnızca bu sinifla konusur."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from batcave.backends.base import FirewallBackend
from batcave.core.platform_info import PlatformInfo
from batcave.core.privileges import PrivilegeLevel, current_privilege
from batcave.models.firewall import (
    BackendAvailability,
    CapabilityInfo,
    FirewallRule,
    FirewallStatus,
)
from batcave.services.elevation import ElevationResult, ElevationService
from batcave.services.rule_manager import RuleManager
from batcave.services.rule_store import RuleStore


@dataclass(frozen=True, slots=True)
class SystemOverview:
    platform: PlatformInfo
    privilege: PrivilegeLevel
    backend_name: str
    availability: BackendAvailability
    capabilities: Sequence[CapabilityInfo]
    elevation_supported: bool
    elevation_method: str


class FirewallManager:
    def __init__(
        self,
        platform: PlatformInfo,
        backend: FirewallBackend,
        elevation: ElevationService,
        store: RuleStore | None = None,
    ) -> None:
        self.platform = platform
        self.backend = backend
        self.elevation = elevation
        self.rules = RuleManager(backend, store)

    def overview(self) -> SystemOverview:
        supported, method = self.elevation.is_supported()
        return SystemOverview(
            platform=self.platform,
            privilege=current_privilege(self.platform.family),
            backend_name=self.backend.display_name,
            availability=self.backend.check_availability(),
            capabilities=self.backend.capabilities(),
            elevation_supported=supported,
            elevation_method=method,
        )

    def snapshot(self) -> tuple[FirewallStatus, list[FirewallRule]]:
        """Firewall durumu ve kurallar (Linux'ta yetki istemi açar).

        Batcave kuralları kayıtla birleştirilir: devre dışı bırakılıp saklanan ve
        firewall'da bulunamayan kurallar da listede görünür.
        """
        status, rules = self.backend.snapshot()
        merged = self.rules.merge(rules)
        status.managed_rule_count = sum(1 for r in merged if r.managed)
        status.total_rule_count = len(merged)
        return status, merged

    def test_elevation(self) -> ElevationResult:
        """Zararsız 'ping' islemiyle yetki yükseltme zincirini dogrular."""
        return self.elevation.run("ping")
