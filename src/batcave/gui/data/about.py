"""About sayfasinin bilgileri.

Geliştirici, depo adresi ve lisans (MIT) kullanıcı tarafından verildi (2026-12-10).
"""

from __future__ import annotations

from dataclasses import dataclass
from importlib import metadata


@dataclass(frozen=True, slots=True)
class ProjectInfo:
    developer: str | None = None
    github_url: str | None = None
    license_name: str | None = None
    description: str = (
        "Batcave, Windows Defender Firewall (COM API) ve Linux nftables ile doğrudan "
        "entegre çalışan, platformlar arası bir masaüstü firewall uygulamasıdır. Mevcut "
        "sistem kurallarını korur; yalnızca kendi oluşturduğu, benzersiz etiketli "
        "kuralları yönetir."
    )


PROJECT_INFO = ProjectInfo(
    developer="Özer Işıkhan",
    github_url="https://github.com/sylonx/batcave",
    license_name="MIT",
)

THIRD_PARTY = [
    ("PySide6 (Qt for Python)", "LGPL-3.0", "Arayüz çerçevesi"),
    ("pyqtgraph", "MIT", "Gerçek zamanlı grafikler"),
    ("NumPy", "BSD-3-Clause", "Grafik veri tamponları"),
    ("psutil", "BSD-3-Clause", "Ağ bağlantıları ve sayaçlar"),
    ("Lucide Icons", "ISC", "Arayüz ikonları"),
    ("pywin32 (yalnızca Windows)", "PSF-2.0", "Windows Firewall COM erişimi"),
]


def package_version(name: str) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return "-"
