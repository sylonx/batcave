"""Ortak firewall backend arayüzü."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from typing import Any

from batcave.core.errors import FeatureNotSupportedError, PrivilegeError, ValidationError
from batcave.core.validation import validate_rule
from batcave.i18n import tr
from batcave.models.firewall import (
    BackendAvailability,
    Capability,
    CapabilityInfo,
    FirewallRule,
    FirewallStatus,
    SupportLevel,
    WriteResult,
)
from batcave.services.executor import Executor


class FirewallBackend(ABC):
    """Windows ve Linux backend'lerinin uyacagi sozlesme.

    Yazma islemleri yalnızca Batcave'in kendi kurallarina uygulanır ve yetkili
    yardımcı surece (``executor``) devredilir.
    """

    display_name: str = ""
    platform_key: str = ""  # yardimci surec islem oneki: "linux" / "windows"
    #: Altyapı "devre dışı kural" kavramını kendisi destekliyor mu? (Windows: evet,
    #: nftables: hayır; orada devre dışı kural sistemden kaldırılıp Batcave'de saklanır.)
    native_disable: bool = True
    #: Kural bazında bağlantı günlüğü (Linux nft 'log'); Windows yalnızca profil bazında.
    per_rule_logging = False
    #: Son yetkili yazmadan önce alınan tam sistem yedeğinin yolu ("" = yok / bilinmiyor).
    last_backup = ""

    def __init__(self, executor: Executor | None = None) -> None:
        self._executor = executor

    # ---- tespit ---------------------------------------------------------------------
    @abstractmethod
    def check_availability(self) -> BackendAvailability:
        """Altyapinin bu makinede bulunup bulunmadigini, sistemi degistirmeden kontrol eder."""

    @abstractmethod
    def capabilities(self) -> Sequence[CapabilityInfo]:
        """Bu backend'in gerçek destek tablosu."""

    def support_level(self, capability: Capability) -> SupportLevel:
        for info in self.capabilities():
            if info.capability is capability:
                return info.level
        return SupportLevel.UNSUPPORTED

    def require(self, capability: Capability) -> None:
        if self.support_level(capability) is SupportLevel.UNSUPPORTED:
            raise FeatureNotSupportedError(
                tr("{display_name}: '{value}' bu platformda desteklenmiyor.",
                   display_name=self.display_name, value=capability.value)
            )

    # ---- okuma ----------------------------------------------------------------------
    @abstractmethod
    def snapshot(self) -> tuple[FirewallStatus, list[FirewallRule]]:
        """Durum + tüm kurallar (sistem ve Batcave). Salt-okunur."""

    def get_status(self) -> FirewallStatus:
        return self.snapshot()[0]

    def list_rules(self, managed_only: bool = False) -> list[FirewallRule]:
        rules = self.snapshot()[1]
        return [r for r in rules if r.managed] if managed_only else rules

    # ---- yazma (yalnizca Batcave kurallari) ------------------------------------------
    def _prepare(self, rule: FirewallRule) -> FirewallRule:
        """Yetki istemeden ÖNCE dogrula: geçersiz istek için parola sorulmaz."""
        rule = validate_rule(rule)
        if rule.program_path:
            self.require(Capability.APPLICATION_FILTERING)
        if rule.log and not self.per_rule_logging:
            raise ValidationError(
                tr("Bu platformda kural bazında kayıt yok. Windows Firewall günlüğünü "
                "Ayarlar > Kayıtlar'dan açabilirsiniz."))
        return rule

    def check(self, rule: FirewallRule) -> FirewallRule:
        """Kuralı sisteme dokunmadan doğrular (devre dışı kuralı yalnızca saklarken)."""
        return self._prepare(rule)

    def _call(self, op: str, params: dict[str, Any]) -> dict[str, Any]:
        if self._executor is None:
            raise PrivilegeError(tr("Yetkili işlem çalıştırıcısı yapılandırılmamış."))
        self.last_backup = ""
        result = self._executor(f"{self.platform_key}.{op}", params)
        # Yardımcı süreç her yazmadan önce tam sistem yedeği alır; yolu kayda geçer.
        self.last_backup = str(result.get("backup", "")) if isinstance(result, dict) else ""
        return result

    # ---- açılış servisi / görevi (geçici ve kalıcı kurallar) ----------------------------
    def needs_boot_hook(self, rule: FirewallRule) -> bool:
        """Bu kural için açılışta çalışan servis/görev gerekir mi? Varsayılan: hayır."""
        return False

    def boot_hook_installed(self) -> bool | None:
        """Servis/görev kurulu mu? ``None``: yetkisiz okunamadı (bilinmiyor)."""
        return True

    def add_rule(self, rule: FirewallRule, reuse_id: str | None = None,
                 boot_hook: bool = False) -> WriteResult:
        """Kuralı ekler. ``reuse_id``: devre dışı bırakılıp saklanan kuralı aynı kimlikle
        geri eklemek için (yardımcı süreç biçimi ve çakışmayı yeniden doğrular).
        ``boot_hook``: aynı yetkili çağrıda açılış servisini/görevini de kur."""
        rule = self._prepare(rule)
        rule.id = None
        params: dict[str, Any] = {"rule": rule.to_dict()}
        if reuse_id is not None:
            params["id"] = reuse_id
        if boot_hook:
            params["boot_hook"] = True
        return _result(self._call("add_rule", params))

    def update_rule(self, rule_id: str, rule: FirewallRule,
                    boot_hook: bool = False) -> WriteResult:
        rule = self._prepare(rule)
        rule.id = None
        params: dict[str, Any] = {"id": rule_id, "rule": rule.to_dict()}
        if boot_hook:
            params["boot_hook"] = True
        res = self._call("update_rule", params)
        return _result({**res, "id": rule_id})

    def remove_rule(self, rule_id: str) -> None:
        self._call("remove_rule", {"id": rule_id})

    def apply_batch(self, add: Sequence[FirewallRule], remove: Sequence[str]) -> list[str]:
        """Önce ``add`` kurallarını ekler, sonra ``remove`` kimliklerini siler; eklenen
        kimlikleri döndürür. Varsayılan: tek tek çağrılar, ekleme hatasında eklenenler
        geri alınır. Windows bunu tek yetkili çağrıda (tek UAC onayı) yapar."""
        prepared = [self._prepare(r) for r in add]
        added: list[str] = []
        try:
            for rule in prepared:
                added.append(self.add_rule(rule).id)
        except Exception:
            for rid in reversed(added):
                self.remove_rule(rid)
            raise
        for rid in remove:
            self.remove_rule(rid)
        return added

    def replace_managed(self, rules: Sequence[FirewallRule],
                        boot_hook: bool = False) -> WriteResult:
        """Batcave kurallarının tamamını verilen listeyle değiştirir (geçmişten geri yükleme).

        Kurallar kendi kimlikleriyle yazılır. Linux'ta tek nft işlemi (atomik), Windows'ta
        hata olursa önceki kurallar geri eklenir. Tek yetki istemi."""
        payload = []
        for rule in rules:
            if not rule.id:
                raise ValidationError(tr("Geri yüklenecek kuralın kimliği olmalı."))
            checked = self._prepare(rule)
            payload.append(checked.to_dict() | {"id": rule.id})
        params: dict[str, Any] = {"rules": payload}
        if boot_hook:
            params["boot_hook"] = True
        res = self._call("replace_managed", params)
        return _result({**res, "id": ""})

    def uninstall_boot_hook(self) -> bool:
        """Açılış servisini/görevini kaldırır (firewall kurallarına dokunmaz)."""
        return bool(self._call("uninstall_boot_hook", {})["removed"])

    def remove_all_managed(self) -> object:
        """Batcave'in oluşturduğu TÜM kuralları kaldirir (sistem kurallarina dokunmaz)."""
        return self._call("remove_all", {})["removed"]


def _result(data: dict[str, Any]) -> WriteResult:
    return WriteResult(str(data["id"]), str(data.get("boot_hook", "")),
                       str(data.get("boot_hook_error", "")))
