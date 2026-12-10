"""Kullanıcı/istek verisinin dogrulanmasi.

Firewall'a giden her değer önce buradan gecer. Hem GUI sureci hem de yetkili
yardımcı süreç aynı dogrulamayi yapar (yardımcı süreç GUI'ye guvenmez).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from batcave.core.errors import ValidationError
from batcave.i18n import tr

if TYPE_CHECKING:
    from batcave.models.firewall import FirewallRule

MAX_NAME_LEN = 48
MAX_DESCRIPTION_LEN = 256
MAX_PORT_ITEMS = 16
_NAME_RE = re.compile(r"^[\w .\-]+$", re.UNICODE)
_RULE_ID_RE = re.compile(r"^[0-9a-f]{12}$")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True, slots=True)
class PortRange:
    start: int
    end: int

    @property
    def is_single(self) -> bool:
        return self.start == self.end

    def __str__(self) -> str:
        return str(self.start) if self.is_single else f"{self.start}-{self.end}"


def validate_rule_id(value: str) -> str:
    if not isinstance(value, str) or not _RULE_ID_RE.fullmatch(value):
        raise ValidationError(tr("Geçersiz kural kimliği: {value!r}", value=value))
    return value


def validate_name(value: str) -> str:
    value = value.strip() if isinstance(value, str) else ""
    if not value:
        raise ValidationError(tr("Kural adı boş olamaz."))
    if len(value) > MAX_NAME_LEN:
        raise ValidationError(tr("Kural adı en fazla {MAX_NAME_LEN} karakter olabilir.",
                                 MAX_NAME_LEN=MAX_NAME_LEN))
    if not _NAME_RE.fullmatch(value):
        raise ValidationError(tr("Kural adı yalnızca harf, rakam, boşluk, '.', '-' ve '_' "
                                 "içerebilir."))
    return value


def validate_description(value: str) -> str:
    if not isinstance(value, str):
        raise ValidationError(tr("Açıklama metin olmalı."))
    if len(value) > MAX_DESCRIPTION_LEN:
        raise ValidationError(tr("Açıklama en fazla {MAX_DESCRIPTION_LEN} karakter olabilir.",
                                 MAX_DESCRIPTION_LEN=MAX_DESCRIPTION_LEN))
    if any(ord(c) < 32 for c in value):
        raise ValidationError(tr("Açıklama kontrol karakteri içeremez."))
    return value


def parse_ports(value: str) -> list[PortRange]:
    """``"80"``, ``"80,443"``, ``"1000-2000"`` bicimlerini kabul eder. Boş = tüm portlar."""
    if not isinstance(value, str):
        raise ValidationError(tr("Port metin olmalı."))
    value = value.strip()
    if not value:
        return []
    items = [p.strip() for p in value.split(",")]
    if len(items) > MAX_PORT_ITEMS:
        raise ValidationError(tr("En fazla {MAX_PORT_ITEMS} port/aralık girilebilir.",
                                 MAX_PORT_ITEMS=MAX_PORT_ITEMS))
    result: list[PortRange] = []
    for item in items:
        if not re.fullmatch(r"[0-9]{1,5}(-[0-9]{1,5})?", item):   # yalnızca ASCII rakam
            raise ValidationError(tr("Geçersiz port: {item!r}", item=item))
        start_s, _, end_s = item.partition("-")
        start, end = int(start_s), int(end_s or start_s)
        if not (1 <= start <= 65535 and 1 <= end <= 65535):
            raise ValidationError(tr("Port 1-65535 arasında olmalı: {item!r}", item=item))
        if start > end:
            raise ValidationError(tr("Port aralığı ters: {item!r}", item=item))
        result.append(PortRange(start, end))
    return result


def normalize_ports(value: str) -> str:
    return ",".join(str(p) for p in parse_ports(value))


def parse_address(value: str) -> IPNetwork | None:
    """Tek bir IP veya CIDR. Boş = herhangi. Host bitleri set edilmis CIDR reddedilir."""
    if not isinstance(value, str):
        raise ValidationError(tr("Adres metin olmalı."))
    value = value.strip()
    if not value or value.lower() in {"any", "*"}:
        return None
    if "%" in value:
        # IPv6 bölge kimliği (fe80::1%eth0) firewall kurallarında desteklenmez.
        raise ValidationError(tr("Geçersiz IP/CIDR: {value!r} (arayüz eki '%' kullanılamaz)",
                                 value=value))
    try:
        return ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValidationError(tr("Geçersiz IP/CIDR: {value!r} ({exc})", value=value,
                                 exc=exc)) from exc


def normalize_address(value: str) -> str:
    net = parse_address(value)
    if net is None:
        return ""
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def validate_rule(rule: FirewallRule) -> FirewallRule:
    """Kuralı dogrular ve normallestirilmis bir kopyasını dondurur."""
    from batcave.models.firewall import Action, Direction, FirewallRule, Protocol

    if rule.direction is Direction.OTHER or rule.action is Action.OTHER:
        raise ValidationError(tr("Yön ve eylem açıkça seçilmelidir."))
    if rule.protocol is Protocol.OTHER:
        raise ValidationError(tr("Protokol TCP, UDP veya ANY olmalıdır."))
    local_ports = normalize_ports(rule.local_ports)
    remote_ports = normalize_ports(rule.remote_ports)
    if (local_ports or remote_ports) and rule.protocol is Protocol.ANY:
        raise ValidationError(tr("Port belirtildiğinde protokol TCP veya UDP seçilmelidir."))

    src, dst = parse_address(rule.source), parse_address(rule.destination)
    if src is not None and dst is not None and src.version != dst.version:
        raise ValidationError(tr("Kaynak ve hedef adres aynı IP sürümünde (IPv4/IPv6) olmalı."))

    program = rule.program_path.strip()
    if program:
        if len(program) > 1024 or any(ord(c) < 32 for c in program):
            raise ValidationError(tr("Geçersiz uygulama yolu."))
        if not (program.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", program)):
            raise ValidationError(tr("Uygulama yolu tam (mutlak) yol olmalı."))

    return FirewallRule(
        name=validate_name(rule.name),
        direction=rule.direction,
        action=rule.action,
        protocol=rule.protocol,
        local_ports=local_ports,
        remote_ports=remote_ports,
        source=normalize_address(rule.source),
        destination=normalize_address(rule.destination),
        program_path=program,
        description=validate_description(rule.description),
        enabled=bool(rule.enabled),
        temporary=bool(rule.temporary),
        log=bool(rule.log),
        id=validate_rule_id(rule.id) if rule.id is not None else None,
        managed=rule.managed,
        extra=dict(rule.extra),
    )


def new_rule_id() -> str:
    import secrets

    return secrets.token_hex(6)
