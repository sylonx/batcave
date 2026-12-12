"""Settings sayfasinin veri katmani.

Ayar tanimlari (``SETTINGS``) arayüzü tarif eder. Yalnızca mevcut
``SettingsManager``'in bildigi ve dogruladigi anahtarlar düzenlenebilir; digerleri
sonraki surumlerde etkinlesecegi açıkça belirtilerek devre dışı gösterilir.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field, fields
from enum import StrEnum
from typing import Protocol

from batcave.i18n import tr
from batcave.services.autostart import Autostart
from batcave.services.settings_manager import Settings, SettingsManager

log = logging.getLogger(__name__)


class SettingKind(StrEnum):
    TOGGLE = "toggle"
    CHOICE = "choice"
    NUMBER = "number"


@dataclass(frozen=True, slots=True)
class SettingCategory:
    key: str
    title: str
    icon: str
    description: str


CATEGORIES = [
    SettingCategory("general", tr("Genel"), "settings", tr("Dil ve temel davranışlar.")),
    SettingCategory("appearance", tr("Görünüm"), "layout-dashboard",
                    tr("Tema ve arayüz yoğunluğu.")),
    SettingCategory("notifications", tr("Bildirimler"), "bell",
                    tr("Hangi olaylarda bildirim alacağınız.")),
    SettingCategory("monitoring", tr("Ağ izleme"), "activity", tr("Yenileme sıklığı ve izleme.")),
    SettingCategory("logging", tr("Kayıtlar"), "scroll-text", tr("Olay kaydı ve saklama süresi.")),
    SettingCategory("security", tr("Güvenlik"), "shield", tr("Onaylar ve koruma ilkeleri.")),
    SettingCategory("startup", tr("Başlangıç"), "circle-dot", tr("Uygulamanın açılış davranışı.")),
]


@dataclass(frozen=True, slots=True)
class SettingDef:
    key: str
    category: str
    label: str
    description: str
    kind: SettingKind
    default: object
    choices: tuple[tuple[str, str], ...] = ()
    minimum: int = 0
    maximum: int = 0
    step: int = 1
    suffix: str = ""
    editable: bool = True
    note: str = ""
    extra: dict[str, str] = field(default_factory=dict)


SETTINGS = [
    SettingDef("language", "general", tr("Arayüz dili"), tr("Uygulamada kullanılan dil."),
               SettingKind.CHOICE, "tr", (("tr", "Türkçe"), ("en", "English")),
               note=tr("Yeniden başlatınca uygulanır")),
    SettingDef("minimize_to_tray", "general", tr("Kapatınca sistem tepsisine küçült"),
               tr("Pencere kapatıldığında uygulama arka planda çalışmaya devam eder."),
               SettingKind.TOGGLE, False,
               note=tr("Sistem tepsisi olan masaüstlerinde")),
    SettingDef("theme", "appearance", tr("Tema"), tr("Batcave koyu tema için tasarlandı."),
               SettingKind.CHOICE, "dark", (("dark", tr("Koyu")),), editable=False,
               note=tr("Yalnızca koyu tema")),
    SettingDef("animations", "appearance", tr("Animasyonlar"),
               tr("Sayfa geçişleri ve bildirimlerde kısa animasyonlar."),
               SettingKind.TOGGLE, True),
    SettingDef("sidebar_collapsed", "appearance", tr("Kenar çubuğunu dar başlat"),
               tr("Uygulama açıldığında menü yalnızca ikonlarla gösterilir."),
               SettingKind.TOGGLE, False, note=tr("Yeniden başlatınca uygulanır")),
    SettingDef("notify_blocked", "notifications", tr("Engellenen bağlantılar"),
               tr("Bağlantı günlüğünden yeni engellenen bağlantılar geldiğinde bildirim "
                  "göster."),
               SettingKind.TOGGLE, True),
    SettingDef("notify_rule_change", "notifications", tr("Kural değişiklikleri"),
               tr("Kural eklendiğinde, silindiğinde veya değiştiğinde bildirim göster. "
                  "Hatalar her zaman gösterilir."),
               SettingKind.TOGGLE, True),
    SettingDef("desktop_notifications", "notifications", tr("Masaüstü bildirimleri"),
               tr("Uygulama arka plandayken işletim sistemi bildirimleri."),
               SettingKind.TOGGLE, False, note=tr("Sistem tepsisi olan masaüstlerinde")),
    SettingDef("refresh_interval_ms", "monitoring", tr("Yenileme sıklığı"),
               tr("Aktif bağlantılar ve sayaçlar bu aralıkla yenilenir (500 - 60000 ms)."),
               SettingKind.NUMBER, 2000, minimum=500, maximum=60_000, step=500,
               suffix=" ms"),
    SettingDef("history_window", "monitoring", tr("Grafik geçmişi"),
               tr("Trafik grafiğinde tutulan süre."),
               SettingKind.CHOICE, "300",
               (("300", tr("5 dakika")), ("900", tr("15 dakika")), ("1800", tr("30 dakika")),
                ("3600", tr("1 saat"))),
               note=tr("Grafik görünürken kaydedilir")),
    SettingDef("traffic_alert_mbps", "notifications", tr("Ani trafik uyarısı"),
               tr("Yükleme veya indirme hızı birkaç saniye boyunca bu sınırı aşarsa bildirim "
                  "göster. 0 = kapalı."),
               SettingKind.NUMBER, 0, minimum=0, maximum=100_000, step=10,
               suffix=" Mbit/s"),
    SettingDef("latency_target", "monitoring", tr("Gecikme ölçüm hedefi"),
               tr("Ağ İzleme sayfasında internet gecikmesi bu adrese ping atılarak ölçülür."),
               SettingKind.CHOICE, "1.1.1.1",
               (("1.1.1.1", "Cloudflare (1.1.1.1)"), ("8.8.8.8", "Google (8.8.8.8)"),
                ("9.9.9.9", "Quad9 (9.9.9.9)"))),
    SettingDef("log_retention_days", "logging", tr("Kayıt saklama süresi"),
               tr("Bu süreden eski olaylar otomatik silinir."),
               SettingKind.NUMBER, 30, minimum=1, maximum=365, suffix=tr(" gün")),
    SettingDef("confirm_critical_actions", "security", tr("Kritik işlemlerde onay iste"),
               tr("Kural silme, devre dışı bırakma ve uygulama gibi işlemlerden önce onay."),
               SettingKind.TOGGLE, True, editable=False,
               note=tr("Güvenlik ilkesi gereği kapatılamaz")),
    SettingDef("typed_confirm_bulk", "security", tr("Toplu silmede yazılı onay"),
               tr("Tüm Batcave kurallarını kaldırmak için onay metni yazmak gerekir."),
               SettingKind.TOGGLE, True, editable=False, note=tr("Her zaman açık")),
    SettingDef("start_on_login", "startup", tr("Oturum açılınca başlat"),
               tr("Oturum açtığınızda Batcave'i otomatik başlat. Yalnızca kendi "
                  "kullanıcınız için; yönetici izni gerekmez."),
               SettingKind.TOGGLE, False),
    SettingDef("start_on_login_all_users", "startup", tr("Tüm kullanıcılar için başlat"),
               tr("Bu bilgisayarda oturum açan herkes için Batcave'i otomatik başlat. "
                  "Değiştirmek yönetici izni (parola/UAC) ister."),
               SettingKind.TOGGLE, False, note=tr("Yönetici izni gerekir")),
    SettingDef("start_minimized", "startup", tr("Küçültülmüş başlat"),
               tr("Uygulama pencere göstermeden başlar: tepsiye küçültme açıksa sistem "
                  "tepsisinde, değilse görev çubuğunda simge durumunda."),
               SettingKind.TOGGLE, False),
]


class SettingsProvider(Protocol):
    location: str

    def load(self) -> dict[str, object]: ...
    def save(self, values: dict[str, object]) -> None: ...


def defaults() -> dict[str, object]:
    return {d.key: d.default for d in SETTINGS}


_MANAGED_KEYS = {f.name for f in fields(Settings)}


class ManagerSettingsProvider:
    """``SettingsManager`` ile kalıcı; ``None`` ise yalnızca bellekte (test/demo)."""

    def __init__(self, manager: SettingsManager | None = None,
                 autostart: Autostart | None = None,
                 autostart_all_users: Autostart | None = None) -> None:
        self._manager = manager
        self._memory = Settings()
        self._system: dict[str, Autostart] = {}
        if autostart is not None:
            self._system["start_on_login"] = autostart
        if autostart_all_users is not None:
            self._system["start_on_login_all_users"] = autostart_all_users
        self.location = str(manager.path) if manager else tr("Bellekte (kaydedilmez)")

    def _settings(self) -> Settings:
        return self._manager.settings if self._manager else self._memory

    def load(self) -> dict[str, object]:
        values = defaults()
        s = self._settings()
        for key in _MANAGED_KEYS:
            values[key] = getattr(s, key)
        for key, target in self._system.items():
            try:
                values[key] = target.is_enabled()
            except OSError as exc:
                log.warning("Oturumda başlatma durumu okunamadı (%s): %s", key, exc)
        return values

    def save(self, values: dict[str, object]) -> None:
        """Yalnızca düzenlenebilir ve SettingsManager'in bildigi anahtarlar yazilir."""
        s = self._settings()
        candidate = Settings(**{k: getattr(s, k) for k in _MANAGED_KEYS})
        for d in SETTINGS:
            if d.editable and d.key in _MANAGED_KEYS and d.key in values:
                setattr(candidate, d.key, values[d.key])
        candidate.validate()
        changed: list[tuple[Autostart, bool]] = []
        try:
            for key, target in self._system.items():
                wanted = bool(getattr(candidate, key))
                if target.is_enabled() != wanted:
                    target.set_enabled(wanted)
                    changed.append((target, wanted))
            if self._manager:
                previous = self._manager.settings
                self._manager.settings = candidate
                try:
                    self._manager.save()
                except Exception:
                    self._manager.settings = previous
                    raise
            else:
                self._memory = candidate
        except Exception:
            for target, wanted in reversed(changed):
                try:
                    target.set_enabled(not wanted)
                except Exception as exc:  # noqa: BLE001
                    log.error("Oturumda başlatma geri alınamadı (%s): %s", target.location, exc)
            raise
