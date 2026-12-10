"""Firewall Rules sayfasinin veri katmani.

Sayfa backend'i doğrudan bilmez; ``RulesProvider`` uzerinden çalışır. Canli
saglayici mevcut ``FirewallManager`` / ``RuleManager`` API'sini kullanır (backend
kodu degismez). Yazma islemleri yalnızca Batcave kurallarina uygulanır; sistem
kuralları salt-okunurdur.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from batcave.core.errors import ValidationError
from batcave.core.platform_info import OSFamily
from batcave.core.privileges import PrivilegeLevel
from batcave.core.risk import REMOTE_ACCESS_PORTS as REMOTE_ACCESS_PORTS
from batcave.core.risk import risk_warning as risk_warning
from batcave.core.validation import parse_ports
from batcave.models.firewall import (
    Action,
    Capability,
    Direction,
    FirewallRule,
    FirewallStatus,
    SupportLevel,
    WriteResult,
)
from batcave.models.firewall import (
    Protocol as NetProtocol,
)
from batcave.services.firewall_manager import FirewallManager
from batcave.services.rule_history import RuleSnapshot
from batcave.services.rule_manager import EXTRA_MISSING, EXTRA_STORED, RestorePlan

DIRECTION_TR = {Direction.INBOUND: "Gelen", Direction.OUTBOUND: "Giden",
                Direction.OTHER: "Diğer"}
ACTION_TR = {Action.ALLOW: "İzin ver", Action.BLOCK: "Engelle", Action.OTHER: "Diğer"}
PROTOCOL_TR = {NetProtocol.TCP: "TCP", NetProtocol.UDP: "UDP", NetProtocol.ANY: "Tümü",
               NetProtocol.OTHER: "Diğer"}

BOOT_HOOK_NOTE_LINUX = (
    "Kalıcı kural: nftables kuralları yeniden başlatmada silinir. Kalıcı kuralları açılışta "
    "geri yüklemek için 'batcave-restore' systemd servisi kurulacak. Servis yalnızca "
    "Batcave'in kendi tablosunu yükler; Ayarlar > Başlangıç'tan kaldırılabilir."
)
BOOT_HOOK_NOTE_WINDOWS = (
    "Geçici kural: Windows kuralları kalıcıdır. Geçici kuralları açılışta silmek için "
    "'Batcave\\RemoveTemporaryRules' zamanlanmış görevi kurulacak. Görev yalnızca Batcave'in "
    "geçici olarak işaretlediği kuralları siler; Ayarlar > Başlangıç'tan kaldırılabilir."
)

class RulesProvider(Protocol):
    #: Kurallari okumak parola/UAC istemi acar mi? (Linux, yetkisiz)
    requires_prompt: bool
    #: Kural etkinlestirme/devre disi birakma destekleniyor mu?
    supports_disable: bool
    disable_note: str
    #: Uygulama (program yolu) ile filtreleme destekleniyor mu?
    supports_program: bool
    program_note: str
    #: Yazma islemleri yetki istemi acar mi? (dialog metinleri icin)
    write_prompt_note: str

    def load(self) -> tuple[FirewallStatus, list[FirewallRule]]: ...
    def add(self, rule: FirewallRule) -> WriteResult: ...
    def update(self, rule_id: str, rule: FirewallRule) -> WriteResult: ...
    def remove(self, rule_id: str) -> None: ...
    def restore(self, rule_id: str) -> WriteResult: ...
    def boot_hook_note(self, rule: FirewallRule) -> str:
        """Uygulamadan önce kurulacak açılış servisi/görevi varsa kullanıcıya açıklama."""
        ...
    def view(self, rule_id: str) -> FirewallRule | None: ...


@runtime_checkable
class BootHookProvider(Protocol):
    """Ayarlar > Başlangıç: açılış servisi (Linux) / temizlik görevi (Windows)."""

    boot_hook_title: str
    boot_hook_description: str

    def boot_hook_status(self) -> bool | None: ...
    def uninstall_boot_hook(self) -> bool: ...


@runtime_checkable
class HistoryProvider(Protocol):
    """Kural geçmişi ve geri yükleme (Phase 8)."""

    backup_note: str

    def history(self) -> list[RuleSnapshot]: ...
    def plan_restore(self, snapshot_id: int) -> RestorePlan: ...
    def apply_restore(self, plan: RestorePlan) -> WriteResult: ...


BACKUP_NOTE_LINUX = (
    "Her değişiklikten önce tüm nftables yapılandırmasının yedeği /var/lib/batcave/backups "
    "klasörüne alınır (son 20 yedek, yalnızca root okuyabilir). Yedek alınamazsa değişiklik "
    "yapılmaz. Tam geri yükleme Batcave dışındaki kuralları da değiştirdiği için uygulama "
    "bunu kendisi yapmaz; gerekirse: sudo nft -f <yedek dosyası>")
BACKUP_NOTE_WINDOWS = (
    "Her değişiklikten önce tüm Windows Firewall yapılandırmasının yedeği "
    "%ProgramData%\\Batcave\\backups klasörüne alınır (son 20 yedek). Yedek alınamazsa "
    "değişiklik yapılmaz. Tam geri yükleme Batcave dışındaki kuralları da değiştirdiği için "
    "uygulama bunu kendisi yapmaz; gerekirse yönetici olarak: netsh advfirewall import <dosya>")


class ManagerRulesProvider:
    """FirewallManager uzerinden çalışan saglayici (canli ve demo için aynı)."""

    def __init__(self, manager: FirewallManager, requires_prompt: bool | None = None) -> None:
        self._manager = manager
        linux = manager.platform.family is OSFamily.LINUX
        if requires_prompt is None:
            requires_prompt = linux and manager.overview().privilege is not \
                PrivilegeLevel.ELEVATED
        self.requires_prompt = requires_prompt
        # nftables'ta "devre disi kural" kavrami yok: kural firewall'dan kaldirilir,
        # tanimi Batcave kaydinda saklanir (RuleManager).
        self.supports_disable = True
        self.disable_note = (
            "nftables'ta devre dışı kural kavramı yoktur. Devre dışı bırakılan kural "
            "firewall'dan kaldırılır, tanımı Batcave'de saklanır ve etkinleştirilince "
            "aynen geri eklenir." if linux else ""
        )
        self.supports_logging = manager.backend.per_rule_logging
        self.logging_note = "" if self.supports_logging else (
            "Windows kural bazında kayıt tutmaz. Engellenen bağlantıları görmek için "
            "Güvenlik Olayları sayfasından Windows Firewall günlüğünü açın.")
        level = manager.backend.support_level(Capability.APPLICATION_FILTERING)
        self.supports_program = level is not SupportLevel.UNSUPPORTED
        self.program_note = "" if self.supports_program else (
            "Bu platformda uygulama bazlı kural desteklenmiyor."
        )
        self.write_prompt_note = (
            "Değişiklik için yönetici parolası istenecek." if linux
            else "Değişiklik için Windows yönetici onayı (UAC) istenecek."
        )
        self.backup_note = BACKUP_NOTE_LINUX if linux else BACKUP_NOTE_WINDOWS
        if linux:
            self.boot_hook_title = "Kalıcı kuralları açılışta geri yükle"
            self.boot_hook_description = (
                "nftables kuralları yeniden başlatmada silinir. 'batcave-restore' systemd "
                "servisi açılışta yalnızca Batcave tablosunu ve kalıcı kuralları yükler. "
                "İlk kalıcı kuralı oluşturduğunuzda onayınızla kurulur.")
        else:
            self.boot_hook_title = "Geçici kuralları açılışta sil"
            self.boot_hook_description = (
                "Windows kuralları kalıcıdır. 'Batcave\\RemoveTemporaryRules' zamanlanmış "
                "görevi açılışta yalnızca Batcave'in geçici kurallarını siler. İlk geçici "
                "kuralı oluşturduğunuzda onayınızla kurulur.")

    def load(self) -> tuple[FirewallStatus, list[FirewallRule]]:
        return self._manager.snapshot()

    def add(self, rule: FirewallRule) -> WriteResult:
        return self._manager.rules.add(rule)

    def update(self, rule_id: str, rule: FirewallRule) -> WriteResult:
        return self._manager.rules.update(rule_id, rule)

    def boot_hook_note(self, rule: FirewallRule) -> str:
        if not self._manager.rules.boot_hook_required(rule):
            return ""
        if self._manager.platform.family is OSFamily.LINUX:
            return BOOT_HOOK_NOTE_LINUX
        return BOOT_HOOK_NOTE_WINDOWS

    def remove(self, rule_id: str) -> None:
        self._manager.rules.remove(rule_id)

    def restore(self, rule_id: str) -> WriteResult:
        return self._manager.rules.restore(rule_id)

    def history(self) -> list[RuleSnapshot]:
        return self._manager.rules.history.list()

    def plan_restore(self, snapshot_id: int) -> RestorePlan:
        return self._manager.rules.plan_restore(snapshot_id)

    def apply_restore(self, plan: RestorePlan) -> WriteResult:
        return self._manager.rules.apply_restore(plan)

    def boot_hook_status(self) -> bool | None:
        return self._manager.rules.boot_hook_installed()

    def uninstall_boot_hook(self) -> bool:
        return self._manager.rules.uninstall_boot_hook()

    def view(self, rule_id: str) -> FirewallRule | None:
        return self._manager.rules.view(rule_id)


# ---- gorunum yardimcilari ------------------------------------------------------------


#: Sistem kurallarında (nftables) yön, kuralın bağlı olduğu hook'tan gelir.
HOOK_TR = {"forward": "Yönlendirme", "prerouting": "Ön yönlendirme",
           "postrouting": "Son yönlendirme", "ingress": "Giriş (ingress)",
           "egress": "Çıkış (egress)", "multi": "Birden çok"}


def direction_text(rule: FirewallRule) -> str:
    if rule.direction is Direction.OTHER:
        return HOOK_TR.get(rule.extra.get("hook", ""), DIRECTION_TR[Direction.OTHER])
    return DIRECTION_TR[rule.direction]


def action_text(rule: FirewallRule) -> str:
    if rule.action is Action.OTHER and rule.extra.get("verdict_text"):
        return rule.extra["verdict_text"]
    return ACTION_TR[rule.action]


def protocol_text(rule: FirewallRule) -> str:
    if rule.protocol is NetProtocol.OTHER and rule.extra.get("protocol_number"):
        return f"#{rule.extra['protocol_number']}"
    if rule.protocol is NetProtocol.OTHER and rule.extra.get("protocol_text"):
        return rule.extra["protocol_text"]
    return PROTOCOL_TR[rule.protocol]


def system_rule_summary(rule: FirewallRule) -> str:
    """Salt-okunur sistem kuralı için tek satırlık özet (form alanları her şeyi gösteremez)."""
    row = rule_row(rule)
    return (f"Yön: {row[1]} · Eylem: {row[2]} · Protokol: {row[3]} · Kaynak: {row[4]} · "
            f"Hedef: {row[5]} · Port: {row[6]}")


def _endpoint_text(address: str, iface: str) -> str:
    """Adres; sistem kuralı yalnızca ağ arayüzüyle eşleşiyorsa arayüz adı."""
    if iface:
        return f"{address} · arayüz {iface}" if address else f"Arayüz {iface}"
    return address or "Herhangi"


def port_text(rule: FirewallRule) -> str:
    """Yone göre anlamli port: gelen -> yerel port, giden -> uzak port."""
    local, remote = rule.local_ports, rule.remote_ports
    if local and remote:
        return f"{local} > {remote}"
    return local or remote or "Tümü"


def rule_row(rule: FirewallRule) -> list[str]:
    """Tablo satiri: Kural adı, Yön, Eylem, Protokol, Kaynak, Hedef, Port, Durum."""
    return [
        rule.name,
        direction_text(rule),
        action_text(rule),
        protocol_text(rule),
        _endpoint_text(rule.source, rule.extra.get("in_iface", "")),
        _endpoint_text(rule.destination, rule.extra.get("out_iface", "")),
        port_text(rule),
        state_text(rule),
    ]


def is_missing(rule: FirewallRule) -> bool:
    """Batcave'de etkin kayıtlı ama firewall'da bulunamayan kural."""
    return rule.extra.get(EXTRA_MISSING) == "1"


def is_stored_only(rule: FirewallRule) -> bool:
    """Devre dışı; firewall'da yok, yalnızca Batcave'de saklanıyor (nftables)."""
    return rule.extra.get(EXTRA_STORED) == "1"


def state_text(rule: FirewallRule) -> str:
    if is_missing(rule):
        text = "Firewall'da yok"
    else:
        text = "Etkin" if rule.enabled else "Devre dışı"
    if rule.managed and rule.temporary:
        text += " · geçici"
    if rule.managed and rule.log:
        text += " · kayıt"
    return text


    no_ports = not rule.local_ports and not rule.remote_ports
    no_addr = not rule.source and not rule.destination
    if no_ports and no_addr and not rule.program_path:
        way = "gelen" if rule.direction is Direction.INBOUND else "giden"
        return (f"Bu kural TÜM {way} trafiği engeller. Uzak masaüstü/SSH bağlantınız ve "
                "internet erişiminiz kesilebilir.")
    if rule.direction is Direction.INBOUND:
        try:
            ranges = parse_ports(rule.local_ports)
        except ValidationError:
            ranges = []                      # biçim hatası formda ayrıca gösterilir
        hits = [f"{name} ({p})" for p, (name, protos) in REMOTE_ACCESS_PORTS.items()
                if any(r.start <= p <= r.end for r in ranges)
                and (rule.protocol is NetProtocol.ANY or rule.protocol in protos)]
        if hits:
            return (f"Bu kural uzak erişim portunu engeller: {', '.join(hits)}. Bu makineye "
                    "uzaktan bağlıysanız bağlantınız kesilebilir.")
    return ""
