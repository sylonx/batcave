"""About sayfasinin bilgileri.

Geliştirici, depo adresi ve lisans (MIT) kullanıcı tarafından verildi (2026-12-10).
"""

from __future__ import annotations

from dataclasses import dataclass
from importlib import metadata

from batcave.i18n import tr


@dataclass(frozen=True, slots=True)
class ProjectInfo:
    developer: str | None = None
    github_url: str | None = None
    license_name: str | None = None
    description: str = tr(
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
    (tr("PySide6 (Qt for Python)"), "LGPL-3.0", tr("Arayüz çerçevesi")),
    ("pyqtgraph", "MIT", tr("Gerçek zamanlı grafikler")),
    ("NumPy", "BSD-3-Clause", tr("Grafik veri tamponları")),
    ("psutil", "BSD-3-Clause", tr("Ağ bağlantıları ve sayaçlar")),
    (tr("Lucide Icons"), "ISC", tr("Arayüz ikonları")),
    (tr("pywin32 (yalnızca Windows)"), "PSF-2.0", tr("Windows Firewall COM erişimi")),
]


def package_version(name: str) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return "-"
