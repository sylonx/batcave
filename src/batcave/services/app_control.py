"""Uygulama bazlı ağ erişimi (Application Control).

* Windows: Windows Defender Firewall kuralının ``ApplicationName`` alanı ile gerçek
  uygulama bazlı filtreleme. Engelleme kuralları izin kurallarından önceliklidir.
* Linux: nftables paketin hangi çalıştırılabilir dosyadan geldiğini bilemez; uygulama
  bazlı izin/engelleme DESTEKLENMEZ. Liste yalnızca bilgi amaçlıdır (simüle edilmez).

Erişim değişikliği Batcave'in kendi kurallarıyla yapılır; sistem kurallarına dokunulmaz.
Bir uygulamanın Batcave kuralları tek yetkili çağrıda (tek UAC onayı) değiştirilir.
"""

from __future__ import annotations

import logging
import ntpath
import posixpath
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from batcave.core.errors import FeatureNotSupportedError, ValidationError
from batcave.core.platform_info import OSFamily
from batcave.core.text import sort_key
from batcave.core.validation import MAX_NAME_LEN
from batcave.i18n import tr
from batcave.models.application import AccessResult, AppAccess, AppInfo
from batcave.models.connection import ConnectionInfo
from batcave.models.firewall import (
    Action,
    Capability,
    Direction,
    FirewallRule,
    Protocol,
    SupportLevel,
)
from batcave.services.connection_monitor import ConnectionMonitor
from batcave.services.firewall_manager import FirewallManager

log = logging.getLogger(__name__)

APP_RULE_DESCRIPTION = tr("Batcave uygulama kontrolü")

#: Engellenmesi uzak erişimi veya sistemi bozabilecek süreçler (küçük harf, dosya adı).
CRITICAL_PROCESSES = frozenset({
    "svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "csrss.exe", "smss.exe",
    "system", "spoolsv.exe", "dns.exe", "systemd", "systemd-networkd", "systemd-resolved",
    "networkmanager", "dhclient", "dhcpcd",
})
REMOTE_ACCESS_PROCESSES = frozenset({
    "sshd", "sshd.exe", "mstsc.exe", "termsrv.exe", "teamviewer.exe", "teamviewer",
    "teamviewer_service.exe", "anydesk.exe", "anydesk", "rustdesk.exe", "rustdesk",
    "vncserver", "winvnc.exe", "tvnserver.exe", "x11vnc", "xrdp", "openvpn", "openvpn.exe",
    "wireguard.exe", "wg-quick", "tailscaled", "tailscaled.exe",
})

_UNSAFE_NAME = re.compile(r"[^\w .\-]+", re.UNICODE)


@dataclass(frozen=True, slots=True)
class ProcessEntry:
    pid: int
    name: str
    exe: str


def _psutil_processes() -> list[ProcessEntry]:
    import psutil

    out = []
    for p in psutil.process_iter(["pid", "name", "exe"]):
        info = p.info
        exe = info.get("exe") or ""
        if exe:
            out.append(ProcessEntry(int(info["pid"]), str(info.get("name") or ""), str(exe)))
    return out


def basename(path: str) -> str:
    return (ntpath.basename(path) if "\\" in path else posixpath.basename(path)) or path


def rule_base_name(app_name: str) -> str:
    """Uygulama adından geçerli bir kural adı kökü üretir."""
    clean = _UNSAFE_NAME.sub("_", app_name).strip(" ._-") or tr("uygulama")
    return clean[: MAX_NAME_LEN - len(tr(" - engelle giden"))]


def risk_warning(app: AppInfo, access: AppAccess) -> str:
    """Engelleme uzak erişimi/sistemi kesebilecekse kullanıcıya gösterilecek uyarı."""
    if access is not AppAccess.BLOCKED:
        return ""
    name = basename(app.path).lower()
    if name in REMOTE_ACCESS_PROCESSES:
        return tr("Bu uygulama uzak erişim için kullanılıyor olabilir. Bu bilgisayara uzaktan "
                "bağlıysanız bağlantınız kesilebilir.")
    if name in CRITICAL_PROCESSES:
        return tr("Bu bir sistem sürecidir. Engellemek ağ bağlantısını, ad çözümlemeyi veya "
                "uzak masaüstünü bozabilir.")
    return ""


class ApplicationControl:
    def __init__(self, manager: FirewallManager,
                 processes: Callable[[], Iterable[ProcessEntry]] = _psutil_processes,
                 connections: Callable[[], list[ConnectionInfo]] | None = None,
                 read_rules: bool | None = None) -> None:
        self._manager = manager
        self._processes = processes
        if connections is None:
            monitor = ConnectionMonitor()

            def connections() -> list[ConnectionInfo]:
                return monitor.snapshot().connections

        self._connections = connections
        windows = manager.platform.family is OSFamily.WINDOWS
        self.windows = windows
        level = manager.backend.support_level(Capability.APPLICATION_FILTERING)
        self.supported = level is not SupportLevel.UNSUPPORTED
        # Linux'ta kuralları okumak parola istemi açar; uygulama kuralı da olamaz.
        self._read_rules = windows if read_rules is None else read_rules

    # ---- okuma ------------------------------------------------------------------------
    def _key(self, path: str) -> str:
        return ntpath.normcase(path) if self.windows else path

    def _rules(self) -> list[FirewallRule]:
        return self._manager.snapshot()[1] if self._read_rules else []

    def applications(self) -> list[AppInfo]:
        running: dict[str, tuple[str, str, int]] = {}
        for p in self._processes():
            k = self._key(p.exe)
            name, path, count = running.get(k, (p.name or basename(p.exe), p.exe, 0))
            running[k] = (name, path, count + 1)
        conns: dict[str, int] = {}
        for c in self._connections():
            if c.exe:
                k = self._key(c.exe)
                conns[k] = conns.get(k, 0) + 1
        by_path: dict[str, list[FirewallRule]] = {}
        for r in self._rules():
            if r.program_path:
                by_path.setdefault(self._key(r.program_path), []).append(r)
        keys = set(running) | set(by_path) | set(conns)
        apps = []
        for k in keys:
            rules = by_path.get(k, [])
            if k in running:
                name, path, count = running[k]
            else:
                path = rules[0].program_path if rules else k
                name, count = basename(path), 0
            apps.append(self._app(name, path, rules, conns.get(k, 0), count))
        return sorted(apps, key=lambda a: (-a.connections, -a.running, sort_key(a.name)))

    @staticmethod
    def _app(name: str, path: str, rules: list[FirewallRule], connections: int,
             running: int) -> AppInfo:
        active = [r for r in rules if r.enabled]
        if any(r.action is Action.BLOCK for r in active):
            access = AppAccess.BLOCKED
        elif active:
            access = AppAccess.ALLOWED
        else:
            access = AppAccess.NO_RULE
        return AppInfo(
            name=name, path=path, access=access, rules=[r.name for r in rules],
            connections=connections, managed=any(r.managed for r in rules), running=running,
            system_block=any(not r.managed and r.action is Action.BLOCK for r in active),
        )

    # ---- yazma ------------------------------------------------------------------------
    def plan(self, path: str, name: str, access: AppAccess,
             rules: list[FirewallRule]) -> tuple[list[FirewallRule], list[str]]:
        """(eklenecek kurallar, silinecek Batcave kural kimlikleri)."""
        key = self._key(path)
        remove = [r.id for r in rules
                  if r.managed and r.id and r.program_path
                  and self._key(r.program_path) == key]
        if access is AppAccess.NO_RULE:
            return [], remove
        action = Action.ALLOW if access is AppAccess.ALLOWED else Action.BLOCK
        verb = tr("izin") if action is Action.ALLOW else tr("engelle")
        base = rule_base_name(name)
        add = [
            FirewallRule(
                name=f"{base} - {verb} {label}", direction=direction, action=action,
                protocol=Protocol.ANY, program_path=path,
                description=APP_RULE_DESCRIPTION,
            )
            for direction, label in ((Direction.OUTBOUND, tr("giden")),
                                     (Direction.INBOUND, tr("gelen")))
        ]
        return add, remove

    def set_access(self, path: str, name: str, access: AppAccess) -> AccessResult:
        if not self.supported:
            raise FeatureNotSupportedError(
                tr("Bu platformda uygulama bazlı izin/engelleme desteklenmiyor."))
        if not path:
            raise ValidationError(tr("Uygulama yolu bilinmiyor."))
        rules = self._rules()
        add, remove = self.plan(path, name, access, rules)
        if not add and not remove:
            return AccessResult([], [], [tr("Bu uygulama için kaldırılacak Batcave kuralı yok.")])
        added = self._manager.rules.apply_batch(add, remove)
        warnings = []
        key = self._key(path)
        system_block = any(not r.managed and r.enabled and r.action is Action.BLOCK
                           and r.program_path and self._key(r.program_path) == key
                           for r in rules)
        if access is not AppAccess.BLOCKED and system_block:
            warnings.append(tr("Sistemde bu uygulamayı engelleyen başka bir kural var; Windows'ta "
                               "engelleme kuralları izin kurallarından önceliklidir."))
        log.info("Uygulama erişimi: %s -> %s", path, access.value)
        return AccessResult(added, remove, warnings)
