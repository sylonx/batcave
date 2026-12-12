"""Windows Defender Firewall backend'i (Windows Firewall COM API: HNetCfg.FwPolicy2).

Okuma (durum, profiller, kurallar) standart kullanıcı ile bu surecte yapilir.
Yazma islemleri UAC ile yukseltilmis yardımcı surecte çalışır.
Bu modul Linux'ta da import edilebilir (pywin32 yalnızca kullanilirken yuklenir).
"""

from __future__ import annotations

import importlib.util
import os
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any

from batcave.backends import packet_log, windows_com
from batcave.backends.base import FirewallBackend
from batcave.i18n import tr
from batcave.models.firewall import (
    BackendAvailability,
    Capability,
    CapabilityInfo,
    FirewallRule,
    FirewallStatus,
    SupportLevel,
)
from batcave.services.executor import Executor

SessionFactory = Callable[[], AbstractContextManager[tuple[Any, Any]]]

_CAPS: tuple[CapabilityInfo, ...] = (
    CapabilityInfo(Capability.READ_STATUS, SupportLevel.SUPPORTED),
    CapabilityInfo(Capability.LIST_SYSTEM_RULES, SupportLevel.SUPPORTED),
    CapabilityInfo(
        Capability.MANAGE_OWN_RULES,
        SupportLevel.SUPPORTED,
        tr("Yalnızca 'Batcave' gruplu kurallar değiştirilir."),
    ),
    CapabilityInfo(Capability.FIREWALL_PROFILES, SupportLevel.SUPPORTED,
                   tr("Etki alanı / Özel / Ortak")),
    CapabilityInfo(
        Capability.APPLICATION_FILTERING,
        SupportLevel.SUPPORTED,
        tr("Kural başına executable yolu (ApplicationName) ile."),
    ),
    CapabilityInfo(Capability.IP_CIDR_FILTERING, SupportLevel.SUPPORTED),
    CapabilityInfo(Capability.PORT_FILTERING, SupportLevel.SUPPORTED),
    CapabilityInfo(
        Capability.PACKET_LOGGING,
        SupportLevel.PARTIAL,
        tr("Windows yalnızca profil bazında pfirewall.log tutar; kural bazında kayıt ve kural "
        "adı yok. Günlüğü okumak yönetici onayı ister."),
    ),
)


class WindowsFirewallBackend(FirewallBackend):
    display_name = "Windows Defender Firewall"
    platform_key = "windows"

    def __init__(
        self,
        executor: Executor | None = None,
        session: SessionFactory = windows_com.com_session,
    ) -> None:
        super().__init__(executor)
        self._session = session

    def check_availability(self) -> BackendAvailability:
        system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        fw_dll = system_root / "System32" / "FirewallAPI.dll"
        has_pywin32 = importlib.util.find_spec("win32com") is not None
        details = {
            "FirewallAPI.dll": "var" if fw_dll.exists() else "yok",
            "pywin32": tr("kurulu") if has_pywin32 else tr("kurulu değil"),
        }
        if not fw_dll.exists():
            return BackendAvailability(False, tr("Windows Firewall API bulunamadı."), details)
        if not has_pywin32:
            return BackendAvailability(False, tr("pywin32 paketi kurulu değil."), details)
        return BackendAvailability(True, "", details)

    def capabilities(self) -> Sequence[CapabilityInfo]:
        return _CAPS

    def needs_boot_hook(self, rule: FirewallRule) -> bool:
        return rule.temporary

    def boot_hook_installed(self) -> bool | None:  # pragma: no cover
        from batcave.backends import windows_task

        try:
            with self._session():
                return windows_task.is_installed(windows_task.scheduler_session())
        except Exception:  # noqa: BLE001
            return None

    def apply_batch(self, add: Sequence[FirewallRule], remove: Sequence[str]) -> list[str]:
        prepared = []
        for rule in add:
            r = self._prepare(rule)
            r.id = None
            prepared.append(r.to_dict())
        res = self._call("apply_batch", {"add": prepared, "remove": list(remove)})
        return [str(i) for i in res["ids"]]

    def log_settings(self) -> packet_log.WindowsLogSettings:  # pragma: no cover
        return packet_log.windows_log_settings()

    def read_firewall_log(self, max_lines: int = 5000) -> list[str]:
        """pfirewall.log son satırları (dosya yalnızca yöneticiye açık: UAC)."""
        data = self._call("read_firewall_log", {"max_lines": int(max_lines)})
        return [ln for ln in data.get("lines", []) if isinstance(ln, str)]

    def install_log_export(self) -> None:
        """Engellenen bağlantıların yetki istemeden okunmasını kurar (kullanıcı onayıyla)."""
        self._call("install_log_export", {})

    def uninstall_log_export(self) -> bool:
        return bool(self._call("uninstall_log_export", {}).get("removed", False))

    def set_firewall_logging(self, dropped: bool | None, allowed: bool | None) -> None:
        """Windows Firewall profil günlüğünü açar/kapatır (kullanıcı onayından sonra)."""
        self._call("set_firewall_logging", {"dropped": dropped, "allowed": allowed})

    def snapshot(self) -> tuple[FirewallStatus, list[FirewallRule]]:
        with self._session() as (policy, _factory):
            return windows_com.snapshot(policy)
