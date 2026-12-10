"""Windows Güvenlik Merkezi'ne kayıtlı üçüncü taraf güvenlik ürünleri (salt okuma).

Kaspersky, ESET, Norton gibi ürünler kendi güvenlik duvarlarını veya web
korumalarını çalıştırır; trafiği Windows Güvenlik Duvarı'ndan önce yakalayıp
Batcave kurallarının etkisini görünmez kılabilir. Batcave bu ürünlere dokunmaz,
yalnızca ``root\\SecurityCenter2`` WMI ad alanından adlarını OKUR ve kullanıcıyı
uyarır.

``SecurityCenter2`` yalnızca masaüstü Windows sürümlerinde vardır (Windows Server'da
yoktur); o durumda ``SecurityCenterUnavailable`` yükseltilir ve arayüz hiçbir şey
göstermez. ``productState`` alanı Microsoft tarafından belgelenmemiştir; yaygın
kullanılan bit düzenine göre çözülür ve tanınmayan değerler "bilinmiyor" sayılır.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from batcave.core.errors import BatcaveError
from batcave.i18n import tr

KIND_FIREWALL = "firewall"
KIND_ANTIVIRUS = "antivirus"

#: Windows'un kendi bileşenleri; bunlar Batcave kurallarını atlamaz.
_MICROSOFT_NAMES = ("windows defender", "microsoft defender", "windows firewall")

# productState: 0x00SSDD... ; (state >> 12) & 0xF -> 0 kapalı, 1 açık, 2 ertelendi,
# 3 süresi doldu. Belgelenmemiştir; yalnızca 0 "kesin kapalı" sayılır.
_STATE_OFF = 0
_STATE_ON = 1


class SecurityCenterUnavailable(BatcaveError):
    """Windows Güvenlik Merkezi sorgulanamadı (Windows Server, WMI hatası vb.)."""


@dataclass(frozen=True, slots=True)
class SecurityProduct:
    name: str
    kinds: frozenset[str]
    #: True açık, False kapalı, None bilinmiyor.
    enabled: bool | None

    @property
    def is_firewall(self) -> bool:
        return KIND_FIREWALL in self.kinds


def _enabled(state: Any) -> bool | None:
    if not isinstance(state, int) or isinstance(state, bool) or state < 0:
        return None
    code = (state >> 12) & 0xF
    if code == _STATE_ON:
        return True
    if code == _STATE_OFF:
        return False
    return None


def is_microsoft(name: str) -> bool:
    low = name.casefold()
    return any(m in low for m in _MICROSOFT_NAMES)


def parse_products(firewalls: Iterable[Any], antiviruses: Iterable[Any]) -> list[SecurityProduct]:
    """WMI nesnelerini (``displayName``, ``productState``) ürün listesine çevirir.

    Aynı ad iki sınıfta da varsa (ör. Kaspersky hem antivirüs hem firewall) tek
    kayıtta birleşir; biri açıksa ürün açık sayılır.
    """
    merged: dict[str, tuple[set[str], list[bool | None]]] = {}
    order: list[str] = []
    for kind, items in ((KIND_FIREWALL, firewalls), (KIND_ANTIVIRUS, antiviruses)):
        for item in items:
            name = str(getattr(item, "displayName", "") or "").strip()
            if not name:
                continue
            if name not in merged:
                merged[name] = (set(), [])
                order.append(name)
            kinds, states = merged[name]
            kinds.add(kind)
            states.append(_enabled(getattr(item, "productState", None)))
    out: list[SecurityProduct] = []
    for name in order:
        kinds, states = merged[name]
        if True in states:
            enabled: bool | None = True
        elif states and all(s is False for s in states):
            enabled = False
        else:
            enabled = None
        out.append(SecurityProduct(name, frozenset(kinds), enabled))
    return out


def third_party_active(products: Iterable[SecurityProduct]) -> list[SecurityProduct]:
    """Microsoft dışı ve kapalı olduğu bilinmeyen ürünler (uyarılacaklar)."""
    return [p for p in products if not is_microsoft(p.name) and p.enabled is not False]


def query_products() -> list[SecurityProduct]:  # pragma: no cover - Windows
    """``root\\SecurityCenter2``'yi sorgular. Yalnızca okur; yönetici gerekmez."""
    try:
        import pythoncom
        import win32com.client
    except ImportError as exc:
        raise SecurityCenterUnavailable(tr("pywin32 kurulu değil (pip install pywin32).")) from exc

    pythoncom.CoInitialize()
    try:
        try:
            wmi = win32com.client.GetObject(r"winmgmts:\\.\root\SecurityCenter2")
            firewalls = list(wmi.ExecQuery("SELECT displayName, productState FROM FirewallProduct"))
            avs = list(wmi.ExecQuery("SELECT displayName, productState FROM AntiVirusProduct"))
        except Exception as exc:  # noqa: BLE001 - pywin32 com_error tipi platforma bağlı
            raise SecurityCenterUnavailable(
                tr("Windows Güvenlik Merkezi okunamadı: {error}", error=exc)) from exc
        return parse_products(firewalls, avs)
    finally:
        pythoncom.CoUninitialize()
