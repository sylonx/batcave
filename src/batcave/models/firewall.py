"""Backend'ler arasında ortak kullanılan firewall veri modelleri.

Phase 1'de yalnızca sozlesme tanimlanir; kurallar Phase 2/3'te kullanilacak.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from batcave.i18n import tr

# Uygulamanin olusturdugu her kural bu etiketle isaretlenir (Phase 2).
# Windows: kural Grouping alani, Linux: ayri "inet batcave" tablosu.
BATCAVE_RULE_TAG = "Batcave"


class Direction(StrEnum):
    INBOUND = "inbound"
    OUTBOUND = "outbound"
    OTHER = "other"  # yalnizca sistem kurallarini gostermek icin (or. forward zinciri)


class Protocol(StrEnum):
    TCP = "tcp"
    UDP = "udp"
    ANY = "any"
    OTHER = "other"  # yalnizca sistem kurallari (ICMP vb.); Batcave bununla kural olusturmaz


class Action(StrEnum):
    ALLOW = "allow"
    BLOCK = "block"
    OTHER = "other"  # yalnizca sistem kurallari (jump, log, ...)


class Capability(StrEnum):
    """Bir backend'in gercekten yapabildigi işlemler."""

    READ_STATUS = "read_status"
    LIST_SYSTEM_RULES = "list_system_rules"
    MANAGE_OWN_RULES = "manage_own_rules"
    FIREWALL_PROFILES = "firewall_profiles"          # Domain/Private/Public
    APPLICATION_FILTERING = "application_filtering"  # executable yolu ile filtre
    IP_CIDR_FILTERING = "ip_cidr_filtering"
    PORT_FILTERING = "port_filtering"
    PACKET_LOGGING = "packet_logging"


class SupportLevel(StrEnum):
    SUPPORTED = "supported"
    PARTIAL = "partial"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True, slots=True)
class CapabilityInfo:
    capability: Capability
    level: SupportLevel
    note: str = ""


@dataclass(frozen=True, slots=True)
class BackendAvailability:
    """Backend'in bu makinede kullanilabilir olup olmadigi (salt-okunur tespit)."""

    available: bool
    reason: str = ""
    details: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class FirewallRule:
    """Platformdan bagimsiz kural.

    Adres/port alanları yone göre yorumlanir:
    * ``source`` / ``destination``: paketin kaynak ve hedef IP'si (tek IP veya CIDR).
    * ``local_ports`` / ``remote_ports``: bu makinedeki ve karsi taraftaki portlar.
    ``id`` yalnızca Batcave'in oluşturduğu kurallarda doludur.
    """

    name: str
    direction: Direction
    action: Action
    protocol: Protocol = Protocol.ANY
    local_ports: str = ""
    remote_ports: str = ""
    source: str = ""
    destination: str = ""
    program_path: str = ""
    description: str = ""
    enabled: bool = True
    #: Geçici kural yeniden başlatmada silinir; kalıcı kural kalır (ürün Phase 3).
    temporary: bool = False
    #: Eşleşen yeni bağlantıları günlüğe yaz (Linux: nft 'log'; ürün Phase 6).
    log: bool = False
    id: str | None = None
    # Sistem kurallarini listelerken: kural Batcave'e mi ait?
    managed: bool = False
    # Backend'e ozel ham bilgi (or. nft handle, Windows grubu); yalnizca goruntuleme icin.
    extra: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "direction": self.direction.value,
            "action": self.action.value,
            "protocol": self.protocol.value,
            "local_ports": self.local_ports,
            "remote_ports": self.remote_ports,
            "source": self.source,
            "destination": self.destination,
            "program_path": self.program_path,
            "description": self.description,
            "enabled": self.enabled,
            "temporary": self.temporary,
            "log": self.log,
            "id": self.id,
            "managed": self.managed,
            "extra": dict(self.extra),
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> FirewallRule:
        """Guvenilmeyen sozlukten kural olusturur (tip ve enum kontrollu)."""
        from batcave.core.errors import ValidationError

        def s(key: str) -> str:
            v = data.get(key, "")
            if v is None:
                return ""
            if not isinstance(v, str):
                raise ValidationError(tr("'{key}' metin olmalı", key=key))
            return v

        try:
            direction = Direction(s("direction"))
            action = Action(s("action"))
            protocol = Protocol(s("protocol") or Protocol.ANY.value)
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc
        enabled = data.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ValidationError(tr("'enabled' bool olmalı"))
        temporary = data.get("temporary", False)
        if not isinstance(temporary, bool):
            raise ValidationError(tr("'temporary' bool olmalı"))
        log_flag = data.get("log", False)
        if not isinstance(log_flag, bool):
            raise ValidationError(tr("'log' bool olmalı"))
        rid = data.get("id")
        if rid is not None and not isinstance(rid, str):
            raise ValidationError(tr("'id' metin olmalı"))
        extra = data.get("extra") or {}
        if not isinstance(extra, dict):
            raise ValidationError(tr("'extra' nesne olmalı"))
        return cls(
            name=s("name"),
            direction=direction,
            action=action,
            protocol=protocol,
            local_ports=s("local_ports"),
            remote_ports=s("remote_ports"),
            source=s("source"),
            destination=s("destination"),
            program_path=s("program_path"),
            description=s("description"),
            enabled=enabled,
            temporary=temporary,
            log=log_flag,
            id=rid,
            managed=bool(data.get("managed", False)),
            extra={str(k): str(v) for k, v in extra.items()},
        )


@dataclass(frozen=True, slots=True)
class WriteResult:
    """Yazma işleminin sonucu.

    ``boot_hook``: açılış servisi/görevi durumu ("" = ilgisiz, "installed", "synced",
    "absent", "failed"). "failed" ise kural UYGULANMIŞTIR ama kalıcılık/temizlik adımı
    başarısız olmuştur; ``boot_hook_error`` kullanıcıya gösterilir.
    """

    id: str
    boot_hook: str = ""
    boot_hook_error: str = ""

    @property
    def boot_hook_failed(self) -> bool:
        return self.boot_hook == "failed"


@dataclass(frozen=True, slots=True)
class ProfileStatus:
    """Windows ağ profili (Domain/Private/Public) durumu."""

    name: str
    enabled: bool
    active: bool
    default_inbound: Action
    default_outbound: Action


@dataclass(slots=True)
class FirewallStatus:
    """Firewall'un genel durumu. Alanlarin anlami platforma göre ``summary`` içinde aciklanir."""

    active: bool
    summary: str
    profiles: list[ProfileStatus] = field(default_factory=list)
    details: dict[str, str] = field(default_factory=dict)
    managed_rule_count: int = 0
    total_rule_count: int = 0


def status_to_dict(status: FirewallStatus) -> dict[str, object]:
    return {
        "active": status.active,
        "summary": status.summary,
        "profiles": [
            {"name": p.name, "enabled": p.enabled, "active": p.active,
             "default_inbound": p.default_inbound.value,
             "default_outbound": p.default_outbound.value}
            for p in status.profiles
        ],
        "details": dict(status.details),
        "managed_rule_count": status.managed_rule_count,
        "total_rule_count": status.total_rule_count,
    }


def status_from_dict(data: dict[str, Any]) -> FirewallStatus:
    return FirewallStatus(
        active=bool(data.get("active")),
        summary=str(data.get("summary", "")),
        profiles=[
            ProfileStatus(
                name=str(p["name"]), enabled=bool(p["enabled"]), active=bool(p["active"]),
                default_inbound=Action(p["default_inbound"]),
                default_outbound=Action(p["default_outbound"]),
            )
            for p in data.get("profiles", [])
        ],
        details={str(k): str(v) for k, v in dict(data.get("details", {})).items()},
        managed_rule_count=int(data.get("managed_rule_count", 0)),
        total_rule_count=int(data.get("total_rule_count", 0)),
    )
