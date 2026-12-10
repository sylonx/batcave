"""İşletim sistemi tespiti.

Tüm platform kararlari buradan gecer; GUI veya servisler ``sys.platform``'u
doğrudan okumaz. Boylece testlerde platform kolayca taklit edilebilir.
"""

from __future__ import annotations

import platform
import sys
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from batcave.core.errors import UnsupportedPlatformError
from batcave.i18n import tr


class OSFamily(StrEnum):
    WINDOWS = "windows"
    LINUX = "linux"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True, slots=True)
class PlatformInfo:
    family: OSFamily
    system: str          # "Windows", "Linux", ...
    release: str         # cekirdek / surum
    version: str
    machine: str         # x86_64, AMD64, aarch64 ...
    distro_name: str     # Linux'ta "Debian GNU/Linux 13 (trixie)", Windows'ta "Windows 11" vb.
    python_version: str

    @property
    def is_windows(self) -> bool:
        return self.family is OSFamily.WINDOWS

    @property
    def is_linux(self) -> bool:
        return self.family is OSFamily.LINUX

    @property
    def display_name(self) -> str:
        return f"{self.distro_name} ({self.machine})"


def _family_from_platform(sys_platform: str) -> OSFamily:
    if sys_platform == "win32":
        return OSFamily.WINDOWS
    if sys_platform.startswith("linux"):
        return OSFamily.LINUX
    return OSFamily.UNSUPPORTED


def _read_os_release(path: Path = Path("/etc/os-release")) -> dict[str, str]:
    """``/etc/os-release`` dosyasini guvenli şekilde ayristirir (exec/shell yok)."""
    data: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return data
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        data[key] = value.strip().strip('"').strip("'")
    return data


def detect_platform(
    sys_platform: str | None = None,
    os_release_path: Path = Path("/etc/os-release"),
) -> PlatformInfo:
    """Calisilan işletim sistemini tespit eder."""
    sys_platform = sys_platform or sys.platform
    family = _family_from_platform(sys_platform)

    if family is OSFamily.LINUX:
        osr = _read_os_release(os_release_path)
        distro = osr.get("PRETTY_NAME") or osr.get("NAME") or "Linux"
    elif family is OSFamily.WINDOWS:
        distro = f"Windows {platform.release()}".strip()
    else:
        distro = platform.system() or sys_platform

    return PlatformInfo(
        family=family,
        system=platform.system(),
        release=platform.release(),
        version=platform.version(),
        machine=platform.machine(),
        distro_name=distro,
        python_version=platform.python_version(),
    )


def require_supported(info: PlatformInfo) -> None:
    if info.family is OSFamily.UNSUPPORTED:
        raise UnsupportedPlatformError(
            tr("Batcave yalnızca Windows ve Linux üzerinde çalışır (tespit edilen: {system}).",
               system=info.system)
        )
