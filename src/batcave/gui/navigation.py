"""Uygulama navigasyon modeli: sayfa sırası, ikonlar ve aciklamalar tek yerde."""

from __future__ import annotations

from dataclasses import dataclass

from batcave.i18n import tr


@dataclass(frozen=True, slots=True)
class NavItem:
    key: str
    title: str
    icon: str
    description: str
    pinned_bottom: bool = False


NAV_ITEMS: tuple[NavItem, ...] = (
    NavItem("dashboard", tr("Genel Bakış"), "layout-dashboard",
            tr("Firewall durumu ve sistem özetine genel bakış")),
    NavItem("rules", tr("Firewall Kuralları"), "shield",
            tr("Firewall kurallarını görüntüleyin ve yönetin")),
    NavItem("connections", tr("Aktif Bağlantılar"), "cable",
            tr("Bu bilgisayardaki aktif ağ bağlantıları")),
    NavItem("applications", tr("Uygulama Denetimi"), "app-window",
            tr("Uygulamaların ağ erişimini yönetin")),
    NavItem("events", tr("Güvenlik Olayları"), "scroll-text",
            tr("Engellenen, izin verilen ve sistem olayları")),
    NavItem("monitor", tr("Ağ İzleme"), "activity",
            tr("Gerçek zamanlı ağ trafiği")),
    NavItem("filecheck", tr("Dosya Denetimi"), "file-search",
            tr("Dosyanın gerçek türünü ve şüpheli içeriğini denetleyin")),
    NavItem("settings", tr("Ayarlar"), "settings", tr("Uygulama tercihleri"), pinned_bottom=True),
    NavItem("about", tr("Hakkında"), "info", tr("Sürüm, lisans ve proje bilgileri"),
            pinned_bottom=True),
)


def index_of(key: str) -> int:
    for i, item in enumerate(NAV_ITEMS):
        if item.key == key:
            return i
    raise KeyError(key)
