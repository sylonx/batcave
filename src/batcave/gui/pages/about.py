"""About sayfasi: logo, sürüm, proje aciklamasi, geliştirici/lisans ve bileşenler."""

from __future__ import annotations

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QVBoxLayout

from batcave import __app_name__, __version__
from batcave.gui.branding import logo_pixmap
from batcave.gui.components.buttons import Button
from batcave.gui.components.cards import Card
from batcave.gui.components.lists import KeyValueList
from batcave.gui.components.status import Badge
from batcave.gui.components.text import Text
from batcave.gui.data.about import PROJECT_INFO, THIRD_PARTY, ProjectInfo, package_version
from batcave.gui.pages.common import Page
from batcave.gui.themes import SPACING, Status
from batcave.i18n import tr
from batcave.services.firewall_manager import FirewallManager

NOT_SET = tr("Belirtilmedi")


class AboutPage(Page):
    def __init__(self, manager: FirewallManager, info: ProjectInfo = PROJECT_INFO) -> None:
        super().__init__(tr("Hakkında"))
        self.limit_width()
        self._info = info

        # ---- kahraman kart -----------------------------------------------------------
        hero = Card()
        row = QHBoxLayout()
        row.setSpacing(SPACING.xl)
        logo = QLabel()
        logo.setPixmap(logo_pixmap(150))
        logo.setAccessibleName(tr("Batcave logosu"))
        logo.setContentsMargins(0, SPACING.sm, SPACING.sm, 0)
        row.addWidget(logo, 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(SPACING.xs)
        title_row = QHBoxLayout()
        title_row.setSpacing(SPACING.sm)
        name = Text(__app_name__, "page-title")
        title_row.addWidget(name)
        self.version_badge = Badge(f"v{__version__}", Status.ACCENT)
        title_row.addWidget(self.version_badge, 0, Qt.AlignmentFlag.AlignVCenter)
        title_row.addStretch(1)
        col.addLayout(title_row)
        col.addWidget(Text(tr("Platformlar arası masaüstü firewall"), "secondary"))
        col.addSpacing(SPACING.sm)
        col.addWidget(Text(info.description, wrap=True))
        actions = QHBoxLayout()
        actions.setSpacing(SPACING.sm)
        self.github_button = Button("GitHub deposu", "secondary", "globe")
        self.github_button.setEnabled(bool(info.github_url))
        self.github_button.setToolTip(info.github_url or tr("Depo adresi henüz belirtilmedi"))
        self.github_button.clicked.connect(self._open_github)
        actions.addWidget(self.github_button)
        actions.addStretch(1)
        col.addSpacing(SPACING.sm)
        col.addLayout(actions)
        row.addLayout(col, 1)
        hero.add_layout(row)
        self.body.addWidget(hero)

        grid = QGridLayout()
        grid.setHorizontalSpacing(SPACING.lg)
        grid.setVerticalSpacing(SPACING.lg)

        # ---- proje ---------------------------------------------------------------------
        project = Card(tr("Proje"))
        self.project_list = KeyValueList()
        self.project_list.set_rows([
            (tr("Geliştirici"), info.developer or NOT_SET),
            ("GitHub", info.github_url or NOT_SET),
            (tr("Lisans"), info.license_name or NOT_SET),
            (tr("Sürüm"), __version__),
        ], mono_keys=("GitHub", tr("Sürüm")))
        for key in (tr("Geliştirici"), "GitHub", tr("Lisans")):
            v = self.project_list.values[key]
            if v.text() == NOT_SET:
                v.set_status(Status.MUTED)
        project.add(self.project_list)
        project.layout_.addStretch(1)
        grid.addWidget(project, 0, 0)

        # ---- sistem --------------------------------------------------------------------
        system = Card(tr("Çalışma ortamı"))
        p = manager.platform
        sys_list = KeyValueList()
        sys_list.set_rows([
            (tr("Platform"), p.display_name),
            (tr("Firewall altyapısı"), manager.backend.display_name),
            ("Python", p.python_version),
            ("PySide6", package_version("PySide6")),
            ("pyqtgraph", package_version("pyqtgraph")),
            ("psutil", package_version("psutil")),
        ], mono_keys=("Python", "PySide6", "pyqtgraph", "psutil"))
        system.add(sys_list)
        system.layout_.addStretch(1)
        grid.addWidget(system, 0, 1)

        # ---- ucuncu taraf --------------------------------------------------------------
        libs = Card(tr("Üçüncü taraf bileşenler ve lisansları"))
        lib_grid = QGridLayout()
        lib_grid.setHorizontalSpacing(SPACING.lg)
        lib_grid.setVerticalSpacing(SPACING.sm)
        for r, (lib, lic, purpose) in enumerate(THIRD_PARTY):
            lib_grid.addWidget(Text(lib), r, 0)
            lib_grid.addWidget(Text(purpose, "secondary"), r, 1)
            lib_grid.addWidget(Badge(lic, Status.NEUTRAL), r, 2, Qt.AlignmentFlag.AlignRight)
        lib_grid.setColumnStretch(1, 1)
        libs.add_layout(lib_grid)
        grid.addWidget(libs, 1, 0, 1, 2)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        self.body.addLayout(grid)
        self.body.addStretch(1)

    def _open_github(self) -> None:
        if self._info.github_url and self._info.github_url.startswith("https://"):
            QDesktopServices.openUrl(QUrl(self._info.github_url))
