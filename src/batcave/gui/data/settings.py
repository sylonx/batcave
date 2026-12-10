"""Settings sayfasinin veri katmani.

Ayar tanimlari (``SETTINGS``) arayüzü tarif eder. Yalnızca mevcut
``SettingsManager``'in bildigi ve dogruladigi anahtarlar düzenlenebilir; digerleri
sonraki surumlerde etkinlesecegi açıkça belirtilerek devre dışı gösterilir.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from enum import StrEnum
from typing import Protocol

from batcave.services.settings_manager import Settings, SettingsManager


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
    SettingCategory("general", "Genel", "settings", "Dil ve temel davranışlar."),
    SettingCategory("appearance", "Görünüm", "layout-dashboard", "Tema ve arayüz yoğunluğu."),
    SettingCategory("notifications", "Bildirimler", "bell", "Hangi olaylarda bildirim alacağınız."),
    SettingCategory("monitoring", "Ağ izleme", "activity", "Yenileme sıklığı ve izleme."),
    SettingCategory("logging", "Kayıtlar", "scroll-text", "Olay kaydı ve saklama süresi."),
    SettingCategory("security", "Güvenlik", "shield", "Onaylar ve koruma ilkeleri."),
    SettingCategory("startup", "Başlangıç", "circle-dot", "Uygulamanın açılış davranışı."),
]


@dataclass(frozen=True, slots=True)
class SettingDef:
    key: str
    category: str
    label: str
    description: str
    kind: SettingKind
    default: object
    #: CHOICE icin (deger, etiket) ciftleri
    choices: tuple[tuple[str, str], ...] = ()
    minimum: int = 0
    maximum: int = 0
    step: int = 1
    suffix: str = ""
    #: ``False``: bu surumde degistirilemez; ``note`` nedenini soyler.
    editable: bool = True
    note: str = ""
    extra: dict[str, str] = field(default_factory=dict)


_SOON = "Sonraki sürümde"

SETTINGS = [
    # Genel
    SettingDef("language", "general", "Arayüz dili", "Uygulamada kullanılan dil.",
               SettingKind.CHOICE, "tr", (("tr", "Türkçe"),), editable=False,
               note="Şu an yalnızca Türkçe"),
    SettingDef("minimize_to_tray", "general", "Kapatınca sistem tepsisine küçült",
               "Pencere kapatıldığında uygulama arka planda çalışmaya devam eder.",
               SettingKind.TOGGLE, False, editable=False, note=_SOON),
    # Gorunum
    SettingDef("theme", "appearance", "Tema", "Batcave koyu tema için tasarlandı.",
               SettingKind.CHOICE, "dark", (("dark", "Koyu"),), editable=False,
               note="Yalnızca koyu tema"),
    SettingDef("animations", "appearance", "Animasyonlar",
               "Sayfa geçişleri ve bildirimlerde kısa animasyonlar.",
               SettingKind.TOGGLE, True, editable=False, note=_SOON),
    SettingDef("sidebar_collapsed", "appearance", "Kenar çubuğunu dar başlat",
               "Uygulama açıldığında menü yalnızca ikonlarla gösterilir.",
               SettingKind.TOGGLE, False, editable=False, note=_SOON),
    # Bildirimler
    SettingDef("notify_blocked", "notifications", "Engellenen bağlantılar",
               "Bir bağlantı engellendiğinde bildirim göster.",
               SettingKind.TOGGLE, True, editable=False, note=_SOON),
    SettingDef("notify_rule_change", "notifications", "Kural değişiklikleri",
               "Kural eklendiğinde, silindiğinde veya değiştiğinde bildirim göster.",
               SettingKind.TOGGLE, True, editable=False, note=_SOON),
    SettingDef("desktop_notifications", "notifications", "Masaüstü bildirimleri",
               "Uygulama arka plandayken işletim sistemi bildirimleri.",
               SettingKind.TOGGLE, False, editable=False, note=_SOON),
    # Ag izleme
    SettingDef("refresh_interval_ms", "monitoring", "Yenileme sıklığı",
               "Aktif bağlantılar ve sayaçlar bu aralıkla yenilenir (500 - 60000 ms).",
               SettingKind.NUMBER, 2000, minimum=500, maximum=60_000, step=500,
               suffix=" ms"),
    SettingDef("history_window", "monitoring", "Grafik geçmişi",
               "Trafik grafiğinde tutulan süre.",
               SettingKind.CHOICE, "300", (("300", "5 dakika"),), editable=False,
               note=_SOON),
    # Kayitlar
    SettingDef("log_retention_days", "logging", "Kayıt saklama süresi",
               "Bu süreden eski olaylar otomatik silinir.",
               SettingKind.NUMBER, 30, minimum=1, maximum=365, suffix=" gün"),
    # Guvenlik
    SettingDef("confirm_critical_actions", "security", "Kritik işlemlerde onay iste",
               "Kural silme, devre dışı bırakma ve uygulama gibi işlemlerden önce onay.",
               SettingKind.TOGGLE, True, editable=False,
               note="Güvenlik ilkesi gereği kapatılamaz"),
    SettingDef("typed_confirm_bulk", "security", "Toplu silmede yazılı onay",
               "Tüm Batcave kurallarını kaldırmak için onay metni yazmak gerekir.",
               SettingKind.TOGGLE, True, editable=False, note="Her zaman açık"),
    # Baslangic
    SettingDef("start_on_login", "startup", "Oturum açılınca başlat",
               "Bilgisayar açıldığında Batcave'i otomatik başlat.",
               SettingKind.TOGGLE, False, editable=False, note=_SOON),
    SettingDef("start_minimized", "startup", "Küçültülmüş başlat",
               "Uygulama pencere göstermeden başlar.",
               SettingKind.TOGGLE, False, editable=False, note=_SOON),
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

    def __init__(self, manager: SettingsManager | None = None) -> None:
        self._manager = manager
        self._memory = Settings()
        self.location = str(manager.path) if manager else "Bellekte (kaydedilmez)"

    def _settings(self) -> Settings:
        return self._manager.settings if self._manager else self._memory

    def load(self) -> dict[str, object]:
        values = defaults()
        s = self._settings()
        for key in _MANAGED_KEYS:
            values[key] = getattr(s, key)
        return values

    def save(self, values: dict[str, object]) -> None:
        """Yalnızca düzenlenebilir ve SettingsManager'in bildigi anahtarlar yazilir."""
        s = self._settings()
        candidate = Settings(**{k: getattr(s, k) for k in _MANAGED_KEYS})
        for d in SETTINGS:
            if d.editable and d.key in _MANAGED_KEYS and d.key in values:
                setattr(candidate, d.key, values[d.key])
        candidate.validate()  # gecersizse ValueError: sessizce yutulmaz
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
