"""Windows Firewall COM API (INetFwPolicy2 / INetFwRule) islemleri.

* Okuma (durum, profiller, kural listesi) standart kullanıcı ile çalışır.
* Yazma islemleri yönetici ister; yetkili yardımcı surecte calistirilir.
* Yalnızca ``Grouping == "Batcave"`` olan ve adinda ``[bcv:<id>]`` etiketi
  bulunan kurallar değiştirilir/silinir. Firewall açık/kapalı durumu, profil
  varsayilanlari ve diğer kurallar ASLA değiştirilmez.

COM nesneleri parametre olarak verilir; testlerde sahte nesnelerle çalışır.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from batcave.core.errors import BatcaveError, RuleNotFoundError, ValidationError
from batcave.core.validation import validate_rule, validate_rule_id
from batcave.i18n import tr
from batcave.models.firewall import (
    BATCAVE_RULE_TAG,
    Action,
    Direction,
    FirewallRule,
    FirewallStatus,
    ProfileStatus,
    Protocol,
)

# NET_FW_* sabitleri (icftypes.h)
PROFILE_DOMAIN, PROFILE_PRIVATE, PROFILE_PUBLIC = 1, 2, 4
PROFILE_ALL = 0x7FFFFFFF
#: Windows Türkçe arayüzündeki adlar (Etki alanı / Özel / Ortak).
PROFILES = ((PROFILE_DOMAIN, tr("Etki alanı")), (PROFILE_PRIVATE, tr("Özel")), (PROFILE_PUBLIC,
                                                                                tr("Ortak")))
DIR_IN, DIR_OUT = 1, 2
ACTION_BLOCK, ACTION_ALLOW = 0, 1
PROTO_TCP, PROTO_UDP, PROTO_ANY = 6, 17, 256

# "[bcv:<id>]" kalıcı, "[bcv:<id>:t]" geçici kural (açılışta silinir, bkz. windows_task).
_ID_RE = re.compile(r"\[bcv:([0-9a-f]{12})(:t)?\]$")
_MANAGED_PROPS = (
    "Name", "Description", "Direction", "Action", "Protocol", "LocalPorts", "RemotePorts",
    "LocalAddresses", "RemoteAddresses", "ApplicationName", "Enabled", "Profiles", "Grouping",
)

Policy = Any          # INetFwPolicy2
RuleFactory = Callable[[], Any]  # yeni INetFwRule olusturur

log = logging.getLogger(__name__)


class WindowsFirewallError(BatcaveError):
    """COM cagrisi başarısız oldu."""


@contextmanager
def com_session() -> Iterator[tuple[Policy, RuleFactory]]:  # pragma: no cover - Windows
    """COM'u bu thread için baslatir ve policy nesnesini verir."""
    try:
        import pythoncom
        import win32com.client
    except ImportError as exc:
        raise WindowsFirewallError(tr("pywin32 kurulu değil (pip install pywin32).")) from exc

    pythoncom.CoInitialize()
    try:
        policy = win32com.client.Dispatch("HNetCfg.FwPolicy2")
        yield policy, lambda: win32com.client.Dispatch("HNetCfg.FWRule")
    finally:
        pythoncom.CoUninitialize()


# ---- yardimcilar --------------------------------------------------------------------


def managed_name(rule_id: str, name: str, temporary: bool = False) -> str:
    return f"{name} [bcv:{rule_id}{':t' if temporary else ''}]"


def is_temporary(com_rule: Any) -> bool:
    if managed_id(com_rule) is None:
        return False
    m = _ID_RE.search(getattr(com_rule, "Name", "") or "")
    return bool(m and m.group(2))


def managed_id(com_rule: Any) -> str | None:
    """Kural Batcave'e aitse kimligini dondurur (grup + ad etiketi birlikte sart)."""
    if (getattr(com_rule, "Grouping", "") or "") != BATCAVE_RULE_TAG:
        return None
    m = _ID_RE.search(getattr(com_rule, "Name", "") or "")
    return m.group(1) if m else None


def _addr_from_com(value: str | None) -> str:
    """Windows ``*`` veya ``10.0.0.0/255.0.0.0`` bicimini normallestirir."""
    if not value or value == "*":
        return ""
    out: list[str] = []
    for part in value.split(","):
        try:
            net = ipaddress.ip_network(part, strict=False)
            out.append(str(net.network_address) if net.prefixlen == net.max_prefixlen
                       else str(net))
        except ValueError:
            out.append(part)  # LocalSubnet, DNS, aralik vb. - oldugu gibi goster
    return ",".join(out)


def _ports_from_com(value: str | None) -> str:
    return "" if not value or value == "*" else value


def rule_from_com(r: Any) -> FirewallRule:
    rule_id = managed_id(r)
    direction = {DIR_IN: Direction.INBOUND, DIR_OUT: Direction.OUTBOUND}.get(
        r.Direction, Direction.OTHER
    )
    action = {ACTION_ALLOW: Action.ALLOW, ACTION_BLOCK: Action.BLOCK}.get(r.Action, Action.OTHER)
    proto_num = int(r.Protocol)
    protocol = {PROTO_TCP: Protocol.TCP, PROTO_UDP: Protocol.UDP, PROTO_ANY: Protocol.ANY}.get(
        proto_num, Protocol.OTHER
    )
    local, remote = _addr_from_com(r.LocalAddresses), _addr_from_com(r.RemoteAddresses)
    inbound = direction is Direction.INBOUND
    name = r.Name or ""
    if rule_id:
        name = _ID_RE.sub("", name).rstrip()
    return FirewallRule(
        name=name,
        direction=direction,
        action=action,
        protocol=protocol,
        local_ports=_ports_from_com(r.LocalPorts) if protocol in (Protocol.TCP, Protocol.UDP)
        else "",
        remote_ports=_ports_from_com(r.RemotePorts) if protocol in (Protocol.TCP, Protocol.UDP)
        else "",
        source=remote if inbound else local,
        destination=local if inbound else remote,
        program_path=r.ApplicationName or "",
        description=r.Description or "",
        enabled=bool(r.Enabled),
        temporary=is_temporary(r),
        id=rule_id,
        managed=rule_id is not None,
        extra={"group": r.Grouping or "", "protocol_number": str(proto_num),
               "profiles": str(r.Profiles)},
    )


def _apply_to_com(com_rule: Any, rule: FirewallRule, rule_id: str) -> None:
    """Dogrulanmis kuralı COM nesnesine yazar. Sıralama onemlidir (Protocol, portlardan önce)."""
    inbound = rule.direction is Direction.INBOUND
    com_rule.Name = managed_name(rule_id, rule.name, rule.temporary)
    com_rule.Description = rule.description
    com_rule.Grouping = BATCAVE_RULE_TAG
    com_rule.Direction = DIR_IN if inbound else DIR_OUT
    com_rule.Action = ACTION_ALLOW if rule.action is Action.ALLOW else ACTION_BLOCK
    com_rule.Protocol = {Protocol.TCP: PROTO_TCP, Protocol.UDP: PROTO_UDP}.get(
        rule.protocol, PROTO_ANY
    )
    if rule.protocol in (Protocol.TCP, Protocol.UDP):
        com_rule.LocalPorts = rule.local_ports or "*"
        com_rule.RemotePorts = rule.remote_ports or "*"
    local = rule.destination if inbound else rule.source
    remote = rule.source if inbound else rule.destination
    com_rule.LocalAddresses = local or "*"
    com_rule.RemoteAddresses = remote or "*"
    if rule.program_path:
        com_rule.ApplicationName = rule.program_path
    com_rule.Profiles = PROFILE_ALL
    com_rule.Enabled = bool(rule.enabled)


def _find_managed(policy: Policy, rule_id: str) -> Any:
    validate_rule_id(rule_id)
    matches = [r for r in policy.Rules if managed_id(r) == rule_id]
    if not matches:
        raise RuleNotFoundError(tr("Batcave kuralı bulunamadı: {rule_id}", rule_id=rule_id))
    if len(matches) > 1:
        raise WindowsFirewallError(tr("Aynı kimlikle birden fazla kural var: {rule_id}",
                                      rule_id=rule_id))
    return matches[0]


# ---- okuma --------------------------------------------------------------------------


def read_status(policy: Policy) -> FirewallStatus:
    current = int(policy.CurrentProfileTypes)
    profiles: list[ProfileStatus] = []
    for bit, name in PROFILES:
        profiles.append(ProfileStatus(
            name=name,
            enabled=bool(policy.FirewallEnabled(bit)),
            active=bool(current & bit),
            default_inbound=Action.ALLOW if policy.DefaultInboundAction(bit) == ACTION_ALLOW
            else Action.BLOCK,
            default_outbound=Action.ALLOW if policy.DefaultOutboundAction(bit) == ACTION_ALLOW
            else Action.BLOCK,
        ))
    active_profiles = [p for p in profiles if p.active]
    is_on = bool(active_profiles) and all(p.enabled for p in active_profiles)
    names = ", ".join(p.name for p in active_profiles) or "-"
    return FirewallStatus(
        active=is_on,
        summary=tr("Aktif profil: {names} - firewall {v0}", names=names,
                   v0=tr('açık') if is_on else tr('KAPALI')),
        profiles=profiles,
        details={"active_profiles": names},
    )


def list_rules(policy: Policy) -> list[FirewallRule]:
    return [rule_from_com(r) for r in policy.Rules]


def snapshot(policy: Policy) -> tuple[FirewallStatus, list[FirewallRule]]:
    status = read_status(policy)
    rules = list_rules(policy)
    status.total_rule_count = len(rules)
    status.managed_rule_count = sum(1 for r in rules if r.managed)
    return status, rules


# ---- yazma (yonetici) ------------------------------------------------------------------


def add_rule(policy: Policy, factory: RuleFactory, rule: FirewallRule, rule_id: str) -> str:
    rule = validate_rule(rule)
    validate_rule_id(rule_id)
    if any(managed_id(r) == rule_id for r in policy.Rules):
        raise WindowsFirewallError(tr("Kimlik zaten kullanılıyor: {rule_id}", rule_id=rule_id))
    com_rule = factory()
    _apply_to_com(com_rule, rule, rule_id)
    policy.Rules.Add(com_rule)
    return rule_id


def update_rule(policy: Policy, rule_id: str, rule: FirewallRule) -> None:
    """Kuralı yerinde gunceller; hata olursa eski degerleri geri yukler (rollback)."""
    rule = validate_rule(rule)
    com_rule = _find_managed(policy, rule_id)
    backup = {p: getattr(com_rule, p) for p in _MANAGED_PROPS}
    if backup["ApplicationName"] and not rule.program_path:
        # COM, ApplicationName'e bos atamayi guvenilir sekilde kabul etmiyor.
        raise ValidationError(
            tr("Uygulama yolu olan kuraldan yol kaldırılamaz; kuralı silip yeniden oluşturun.")
        )
    try:
        _apply_to_com(com_rule, rule, rule_id)
    except Exception as exc:
        failed = _restore(com_rule, backup)
        if failed:
            raise WindowsFirewallError(
                tr("Güncelleme başarısız ({exc}); geri alma da tamamlanamadı, şu alanlar eski "
                   "haline dönmedi: {v0}. Kuralı kontrol edin.", exc=exc, v0=", ".join(failed))
            ) from exc
        raise


def _restore(com_rule: Any, backup: dict[str, Any]) -> list[str]:
    """En iyi çaba geri yükleme; geri yüklenemeyen alanları döndürür (sessizce yutulmaz).
    Protocol portlardan önce yazılmalı."""
    failed: list[str] = []
    for prop in ("Protocol", *[p for p in _MANAGED_PROPS if p != "Protocol"]):
        try:
            setattr(com_rule, prop, backup[prop])
        except Exception as exc:  # noqa: BLE001 - toplanır ve raporlanır
            log.error("Geri alma: %s alanı geri yüklenemedi: %s", prop, exc)
            failed.append(prop)
    return failed


def remove_rule(policy: Policy, rule_id: str) -> None:
    com_rule = _find_managed(policy, rule_id)
    name = com_rule.Name
    # Rules.Remove ada gore siler; ayni adda Batcave disi kural olmadigini dogrula.
    same_name = [r for r in policy.Rules if r.Name == name]
    if len(same_name) != 1:
        raise WindowsFirewallError(tr("Aynı adda başka kural var; güvenlik için silinmedi."))
    policy.Rules.Remove(name)


def apply_batch(policy: Policy, factory: RuleFactory,
                add: list[tuple[FirewallRule, str]], remove: list[str]) -> list[str]:
    """Birden çok değişikliği tek oturumda uygular (ör. uygulama erişimi).

    Sıra: önce silinecek kuralların varlığı doğrulanır (hiçbir şey değişmeden),
    sonra yeni kurallar eklenir (hata olursa eklenenler geri alınır),
    en son eski kurallar silinir. Böylece yarıda kalan işlemde eski kurallar yerinde kalır.
    """
    for rid in remove:
        _find_managed(policy, rid)
    added: list[str] = []
    try:
        for rule, rid in add:
            added.append(add_rule(policy, factory, rule, rid))
    except Exception:
        for rid in reversed(added):
            try:
                remove_rule(policy, rid)
            except Exception as undo_exc:  # noqa: BLE001 - asıl hata yükseltilir
                log.error("Geri alma başarısız (%s): %s", rid, undo_exc)
        raise
    for rid in remove:
        remove_rule(policy, rid)
    return added


MAX_REPLACE_RULES = 500


def replace_managed(policy: Policy, factory: RuleFactory,
                    rules: list[FirewallRule]) -> int:
    """Batcave grubundaki TÜM kuralları verilen listeyle değiştirir (geri yükleme).

    COM'da işlem (transaction) yoktur; bu yüzden önce mevcut kurallar okunur ve saklanır,
    hata olursa eklenenler silinip eskiler aynı kimliklerle geri eklenir (rollback).
    Sistem kurallarına dokunulmaz."""
    if len(rules) > MAX_REPLACE_RULES:
        raise ValidationError(tr("En fazla {MAX_REPLACE_RULES} kural geri yüklenebilir.",
                                 MAX_REPLACE_RULES=MAX_REPLACE_RULES))
    targets: list[tuple[FirewallRule, str]] = []
    seen: set[str] = set()
    for rule in rules:
        rid = validate_rule_id(rule.id or "")
        if rid in seen:
            raise ValidationError(tr("Geri yüklenecek kuralların kimlikleri benzersiz olmalı."))
        seen.add(rid)
        targets.append((validate_rule(rule), rid))
    originals = [rule_from_com(r) for r in policy.Rules if managed_id(r)]
    try:
        remove_all_managed(policy)
        for rule, rid in targets:
            add_rule(policy, factory, rule, rid)
    except Exception as exc:
        problems = _rollback_replace(policy, factory, originals)
        if problems:
            raise WindowsFirewallError(
                tr("Geri yükleme başarısız ({exc}); önceki kurallar da tam geri alınamadı: {v0}",
                   exc=exc, v0='; '.join(problems))) from exc
        raise
    return len(targets)


def _rollback_replace(policy: Policy, factory: RuleFactory,
                      originals: list[FirewallRule]) -> list[str]:
    problems: list[str] = []
    try:
        remove_all_managed(policy)
    except Exception as exc:  # noqa: BLE001 - raporlanır
        problems.append(f"temizleme: {exc}")
    for rule in originals:
        assert rule.id is not None
        try:
            add_rule(policy, factory, rule, rule.id)
        except Exception as exc:  # noqa: BLE001 - raporlanır
            log.error("Rollback: %s geri eklenemedi: %s", rule.id, exc)
            problems.append(f"{rule.name}: {exc}")
    return problems


def remove_all_managed(policy: Policy) -> int:
    ids = [managed_id(r) for r in policy.Rules]
    count = 0
    for rid in ids:
        if rid:
            remove_rule(policy, rid)
            count += 1
    return count
