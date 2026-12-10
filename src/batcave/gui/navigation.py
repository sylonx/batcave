"""Uygulama navigasyon modeli: sayfa sırası, ikonlar ve aciklamalar tek yerde."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class NavItem:
    key: str
    title: str
    icon: str
    description: str
    pinned_bottom: bool = False   # Ayarlar / Hakkında kenar çubuğunun altında


NAV_ITEMS: tuple[NavItem, ...] = (
    NavItem("dashboard", "Genel Bakış", "layout-dashboard",
            "Firewall durumu ve sistem özetine genel bakış"),
    NavItem("rules", "Firewall Kuralları", "shield",
            "Firewall kurallarını görüntüleyin ve yönetin"),
    NavItem("connections", "Aktif Bağlantılar", "cable",
            "Bu bilgisayardaki aktif ağ bağlantıları"),
    NavItem("applications", "Uygulama Denetimi", "app-window",
            "Uygulamaların ağ erişimini yönetin"),
    NavItem("events", "Güvenlik Olayları", "scroll-text",
            "Engellenen, izin verilen ve sistem olayları"),
    NavItem("monitor", "Ağ İzleme", "activity",
            "Gerçek zamanlı ağ trafiği"),
    NavItem("settings", "Ayarlar", "settings", "Uygulama tercihleri", pinned_bottom=True),
    NavItem("about", "Hakkında", "info", "Sürüm, lisans ve proje bilgileri", pinned_bottom=True),
)


def index_of(key: str) -> int:
    for i, item in enumerate(NAV_ITEMS):
        if item.key == key:
            return i
    raise KeyError(key)
