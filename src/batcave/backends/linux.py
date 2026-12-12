"""Linux nftables backend'i.

Okuma dahil tüm nft cagrilari root ister; bu yuzden hepsi yetkili yardımcı
surecte (``batcave.backends.nft``) çalışır. Batcave yalnızca kendi
``inet batcave`` tablosunu degistirir; diğer tablolar salt-okunur.
"""

from __future__ import annotations

import shutil
from collections.abc import Callable, Sequence
from pathlib import Path

from batcave.backends import packet_log
from batcave.backends.base import FirewallBackend
from batcave.i18n import tr
from batcave.models.firewall import (
    BackendAvailability,
    Capability,
    CapabilityInfo,
    FirewallRule,
    FirewallStatus,
    SupportLevel,
    status_from_dict,
)
from batcave.services.executor import Executor

NFT_TABLE_FAMILY = "inet"
NFT_TABLE_NAME = "batcave"

_EXTRA_SBIN_DIRS = ("/usr/sbin", "/sbin")

_CAPS: tuple[CapabilityInfo, ...] = (
    CapabilityInfo(Capability.READ_STATUS, SupportLevel.SUPPORTED, tr("Root yetkisi gerektirir.")),
    CapabilityInfo(
        Capability.LIST_SYSTEM_RULES, SupportLevel.SUPPORTED, tr("Salt-okunur; root gerektirir.")
    ),
    CapabilityInfo(
        Capability.MANAGE_OWN_RULES,
        SupportLevel.SUPPORTED,
        tr("Yalnızca '{NFT_TABLE_FAMILY} {NFT_TABLE_NAME}' tablosu değiştirilir. Bu tablodaki "
           "'izin ver' kuralı başka tablolardaki engelleri aşamaz.",
           NFT_TABLE_FAMILY=NFT_TABLE_FAMILY, NFT_TABLE_NAME=NFT_TABLE_NAME),
    ),
    CapabilityInfo(
        Capability.FIREWALL_PROFILES,
        SupportLevel.UNSUPPORTED,
        tr("nftables'ta Windows tarzı ağ profili kavramı yoktur."),
    ),
    CapabilityInfo(
        Capability.APPLICATION_FILTERING,
        SupportLevel.UNSUPPORTED,
        tr("nftables bir paketin hangi programdan geldiğini bilmez. cgroup v2 veya kullanıcı "
        "(skuid) eşleşmesi program bazlı filtreleme değildir; Batcave bunu uygulama "
        "kontrolü olarak sunmaz."),
    ),
    CapabilityInfo(Capability.IP_CIDR_FILTERING, SupportLevel.SUPPORTED),
    CapabilityInfo(Capability.PORT_FILTERING, SupportLevel.SUPPORTED),
    CapabilityInfo(
        Capability.PACKET_LOGGING,
        SupportLevel.SUPPORTED,
        tr("Kural bazında: nftables 'log' ifadesi (kernel log / journald), saniyede en fazla "
        "10 yeni bağlantı."),
    ),
)


def find_nft(which: Callable[[str], str | None] = shutil.which) -> str | None:
    found = which("nft")
    if found:
        return found
    for d in _EXTRA_SBIN_DIRS:
        candidate = Path(d) / "nft"
        if candidate.is_file():
            return str(candidate)
    return None


class LinuxFirewallBackend(FirewallBackend):
    display_name = tr("Linux nftables")
    platform_key = "linux"
    native_disable = False
    per_rule_logging = True

    def __init__(
        self,
        nft_locator: Callable[[], str | None] = find_nft,
        executor: Executor | None = None,
    ) -> None:
        super().__init__(executor)
        self._nft_locator = nft_locator

    def check_availability(self) -> BackendAvailability:
        nft = self._nft_locator()
        if nft is None:
            return BackendAvailability(
                False,
                tr("nft komutu bulunamadı. Debian'da: sudo apt install nftables"),
                {"nft": "yok"},
            )
        return BackendAvailability(True, "", {"nft": nft})

    def capabilities(self) -> Sequence[CapabilityInfo]:
        return _CAPS

    def needs_boot_hook(self, rule: FirewallRule) -> bool:
        return rule.enabled and not rule.temporary

    def boot_hook_installed(self) -> bool | None:
        from batcave.backends import linux_boot

        return linux_boot.is_installed()

    def snapshot(self) -> tuple[FirewallStatus, list[FirewallRule]]:
        data = self._call("snapshot", {})
        rules = [FirewallRule.from_dict(r) for r in data.get("rules", [])]
        return status_from_dict(data["status"]), rules

    def install_log_export(self) -> None:
        """Engellenen bağlantıların yetki istemeden okunmasını kurar (kullanıcı onayıyla)."""
        self._call("install_log_export", {})

    def uninstall_log_export(self) -> bool:
        return bool(self._call("uninstall_log_export", {}).get("removed", False))

    def read_packet_log(self, cursor: str | None, since_s: int,
                        privileged: bool) -> list[packet_log.JournalEntry]:
        """Batcave kayıt satırları. ``privileged``: kullanıcı günlüğü okuyamıyorsa pkexec ile."""
        if not privileged:
            return packet_log.read_journal(cursor, since_s)
        data = self._call("read_packet_log", {"cursor": cursor, "since": int(since_s)})
        out = []
        for e in data.get("entries", []):
            if isinstance(e, dict) and isinstance(e.get("ts_us"), int) \
                    and isinstance(e.get("message"), str) and isinstance(e.get("cursor"), str):
                out.append(packet_log.JournalEntry(e["ts_us"], e["message"], e["cursor"]))
        return out
