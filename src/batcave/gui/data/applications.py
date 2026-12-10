"""Application Control sayfasının veri katmanı.

* Canlı sağlayıcı ``ApplicationControl`` servisini kullanır: çalışan uygulamalar (psutil),
  program yolu içeren kurallar ve (Windows'ta) izin/engelleme.
* Demo sağlayıcı aynı servisi demo firewall (bellekte) ve örnek süreçlerle çalıştırır.
* Linux/nftables'ta program yoluna göre filtreleme desteklenmez; sayfa bunu açıkça söyler.
"""

from __future__ import annotations

from typing import Protocol

from batcave.i18n import tr
from batcave.models.application import AccessResult, AppAccess, AppInfo
from batcave.models.connection import ConnectionInfo
from batcave.models.firewall import Action, Direction, FirewallRule
from batcave.models.firewall import Protocol as NetProtocol
from batcave.services.app_control import ApplicationControl, ProcessEntry, risk_warning
from batcave.services.firewall_manager import FirewallManager

__all__ = ["ACCESS_TR", "AccessResult", "AppAccess", "AppInfo", "ApplicationsProvider",
           "DemoApplicationsProvider", "LiveApplicationsProvider", "risk_warning"]

ACCESS_TR = {AppAccess.ALLOWED: tr("İzinli"), AppAccess.BLOCKED: tr("Engelli"),
             AppAccess.NO_RULE: tr("Kural yok (varsayılan)")}

SUPPORTED_NOTE = tr(
    "Erişim, Windows Defender Firewall'da uygulamanın yoluna bağlı Batcave kurallarıyla "
    "değiştirilir. Engelleme kuralları izin kurallarından önceliklidir. Sistem kurallarına "
    "dokunulmaz."
)
UNSUPPORTED_NOTE = tr(
    "Linux'ta nftables bir paketin hangi programdan geldiğini bilemez; bu nedenle "
    "uygulama bazlı izin/engelleme desteklenmiyor. Liste yalnızca bilgi amaçlıdır: "
    "çalışan uygulamalar ve ağ bağlantıları. IP, port ve protokol kuralları için "
    "Firewall Kuralları sayfasını kullanın."
)


class ApplicationsProvider(Protocol):
    supported: bool        # platform uygulama bazlı filtreleme yapabiliyor mu
    can_modify: bool       # erişim değiştirilebilir mi
    support_note: str

    def applications(self) -> list[AppInfo]: ...
    def set_access(self, app: AppInfo, access: AppAccess) -> AccessResult: ...


class LiveApplicationsProvider:
    def __init__(self, manager: FirewallManager,
                 control: ApplicationControl | None = None) -> None:
        self._control = control or ApplicationControl(manager)
        self.supported = self._control.supported
        self.can_modify = self.supported
        self.support_note = SUPPORTED_NOTE if self.supported else UNSUPPORTED_NOTE

    def applications(self) -> list[AppInfo]:
        return self._control.applications()

    def set_access(self, app: AppInfo, access: AppAccess) -> AccessResult:
        return self._control.set_access(app.path, app.name, access)


# ---- demo ---------------------------------------------------------------------------------

def _demo_processes(windows: bool) -> list[ProcessEntry]:
    if windows:
        items = [
            ("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe", 6),
            ("Code.exe", r"C:\Users\Public\AppData\Local\Programs\Microsoft VS Code\Code.exe", 4),
            ("Spotify.exe", r"C:\Program Files\Spotify\Spotify.exe", 2),
            ("python.exe", r"C:\Python312\python.exe", 1),
            ("sshd.exe", r"C:\Windows\System32\OpenSSH\sshd.exe", 1),
            ("svchost.exe", r"C:\Windows\System32\svchost.exe", 9),
            ("notepad.exe", r"C:\Windows\System32\notepad.exe", 1),
        ]
    else:
        items = [
            ("chrome", "/opt/google/chrome/chrome", 6),
            ("code", "/usr/share/code/code", 4),
            ("spotify", "/usr/bin/spotify", 2),
            ("python3", "/usr/bin/python3", 1),
            ("sshd", "/usr/sbin/sshd", 1),
            ("systemd-resolved", "/usr/lib/systemd/systemd-resolved", 1),
            ("gnome-text-editor", "/usr/bin/gnome-text-editor", 1),
        ]
    out, pid = [], 1000
    for name, exe, n in items:
        for _ in range(n):
            pid += 7
            out.append(ProcessEntry(pid, name, exe))
    return out


def _demo_connections(processes: list[ProcessEntry]) -> list[ConnectionInfo]:
    weights = {"chrome": 14, "code": 6, "spotify": 3, "python": 2, "sshd": 1, "svchost": 4,
               "systemd-resolved": 1}
    out = []
    seen: set[str] = set()
    for p in processes:
        if p.exe in seen:
            continue
        seen.add(p.exe)
        n = next((v for k, v in weights.items() if p.name.lower().startswith(k)), 0)
        out += [ConnectionInfo(p.name, p.pid, "192.168.1.24", 40000 + i, "140.82.121.4", 443,
                               "TCP", "ESTABLISHED", "IPv4", p.exe) for i in range(n)]
    return out


def _seed_demo_rules(manager: FirewallManager) -> None:
    """Windows demosu: Batcave'e ait ve sisteme ait birkaç örnek uygulama kuralı."""
    chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    telemetry = r"C:\Program Files\Vendor\telemetry.exe"
    manager.rules.apply_batch([
        FirewallRule(tr("chrome.exe - izin giden"), Direction.OUTBOUND, Action.ALLOW,
                     NetProtocol.ANY, program_path=chrome,
                     description=tr("Batcave uygulama kontrolü")),
        FirewallRule(tr("telemetry.exe - engelle giden"), Direction.OUTBOUND, Action.BLOCK,
                     NetProtocol.ANY, program_path=telemetry,
                     description=tr("Batcave uygulama kontrolü")),
    ], [])
    backend = manager.backend
    rules = getattr(backend, "_rules", None)
    if isinstance(rules, list):
        rules.append(FirewallRule(
            tr("OpenSSH Server (sshd)"), Direction.INBOUND, Action.ALLOW, NetProtocol.TCP,
            local_ports="22", program_path=r"C:\Windows\System32\OpenSSH\sshd.exe",
            id=None, managed=False))


class DemoApplicationsProvider(LiveApplicationsProvider):
    """Gerçek servis mantığı + demo firewall (bellekte) + örnek süreçler."""

    def __init__(self, platform: str = "linux", manager: FirewallManager | None = None) -> None:
        windows = platform == "windows"
        if manager is None:
            from batcave.gui.demo import demo_manager

            manager = demo_manager(platform)
            if windows:
                # Yalnızca bağımsız demoda: paylaşılan demo firewall'un kural sayısı değişmez.
                _seed_demo_rules(manager)
        procs = _demo_processes(windows)
        conns = _demo_connections(procs)
        super().__init__(manager, ApplicationControl(
            manager, processes=lambda: procs, connections=lambda: conns, read_rules=windows))
        if windows:
            self.support_note = tr("Demo verisi (gerçek firewall'a yazılmaz). ") + SUPPORTED_NOTE
