"""Yetki durumu tespiti.

Uygulama HER ZAMAN standart kullanıcı olarak acilabilir. Yetki gerektiren
işlemler ``services.elevation`` uzerinden, ayri ve kisitli bir yardımcı
surece devredilir; GUI'nin kendisi asla root/yönetici olarak calismaz.
"""

from __future__ import annotations

import ctypes
import os
from enum import StrEnum

from batcave.core.platform_info import OSFamily


class PrivilegeLevel(StrEnum):
    STANDARD = "standard"
    ELEVATED = "elevated"   # root / yonetici
    UNKNOWN = "unknown"


def current_privilege(family: OSFamily) -> PrivilegeLevel:
    """Şu anki surecin yetki seviyesini dondurur. Hata gizlenmez, UNKNOWN doner."""
    if family is OSFamily.LINUX:
        geteuid = getattr(os, "geteuid", None)          # yalnızca POSIX'te var
        if geteuid is None:
            return PrivilegeLevel.UNKNOWN
        return PrivilegeLevel.ELEVATED if geteuid() == 0 else PrivilegeLevel.STANDARD
    if family is OSFamily.WINDOWS:
        try:
            shell32 = ctypes.windll.shell32  # type: ignore[attr-defined,unused-ignore]
            return PrivilegeLevel.ELEVATED if shell32.IsUserAnAdmin() else PrivilegeLevel.STANDARD
        except (AttributeError, OSError):
            return PrivilegeLevel.UNKNOWN
    return PrivilegeLevel.UNKNOWN
