"""Uygulama başlatma ve bagimlilik baglama (composition root)."""

from __future__ import annotations

import logging
import sys
from datetime import datetime
from pathlib import Path

from batcave import __app_name__, __version__
from batcave.backends.factory import create_backend
from batcave.core.errors import UnsupportedPlatformError
from batcave.core.logging_setup import configure_logging
from batcave.core.paths import default_paths
from batcave.core.platform_info import (
    OSFamily,
    PlatformInfo,
    detect_platform,
    require_supported,
)
from batcave.core.privileges import PrivilegeLevel, current_privilege
from batcave.i18n import tr
from batcave.services.database_manager import (
    DatabaseError,
    DatabaseManager,
    DatabaseTooNewError,
)
from batcave.services.elevation import HELPER_FROZEN_FLAG, ElevationService
from batcave.services.executor import ElevatedExecutor, Executor, LocalExecutor
from batcave.services.firewall_manager import FirewallManager
from batcave.services.log_manager import EventCategory, LogManager
from batcave.services.rule_store import RuleStore
from batcave.services.settings_manager import SettingsManager

log = logging.getLogger("batcave")


def executor_for(info: PlatformInfo, elevation: ElevationService | None = None) -> Executor:
    """Yetkili işlemleri çalıştıran: zaten yetkiliyse aynı süreçte, değilse yardımcı süreçle."""
    if current_privilege(info.family) is PrivilegeLevel.ELEVATED:
        return LocalExecutor()
    return ElevatedExecutor(elevation or ElevationService(info.family))


def build_manager(info: PlatformInfo, store: RuleStore | None = None) -> FirewallManager:
    """Bilesenleri birbirine baglar. GUI ve CLI aynı yapiyi kullanır."""
    elevation = ElevationService(info.family)
    return FirewallManager(
        platform=info,
        backend=create_backend(info.family, executor_for(info, elevation)),
        elevation=elevation,
        store=store,
    )


def open_database(path: Path, now: datetime | None = None) -> tuple[DatabaseManager, str]:
    """Veritabanını açar. Dosya bozuksa kenara alınır (silinmez) ve yenisi oluşturulur;
    ikinci değer kullanıcıya gösterilecek uyarıdır. Firewall'daki Batcave kuralları
    bir sonraki okumada yeniden kayda alınır. Daha yeni sürüme ait veritabanına
    dokunulmaz (``DatabaseTooNewError``)."""
    db = DatabaseManager(path)
    try:
        db.initialize()
        return db, ""
    except DatabaseTooNewError:
        raise
    except DatabaseError as exc:
        stamp = (now or datetime.now()).strftime("%Y%m%d-%H%M%S")
        aside = path.with_name(f"{path.stem}.bozuk-{stamp}{path.suffix}")
        log.error("%s Dosya kenara alındı: %s", exc, aside)
        path.replace(aside)
        db = DatabaseManager(path)
        db.initialize()
        return db, tr("Veritabanı bozuk olduğu için yenisi oluşturuldu. Eski dosya: {aside}. "
                      "Firewall'daki Batcave kuralları korunur; geçmiş ve olay kayıtları eski "
                      "dosyada kalır.", aside=aside)


def open_rule_store(info: PlatformInfo) -> RuleStore:
    """Kullanıcının Batcave veritabanındaki kural kaydı (GUI ve CLI ortak)."""
    paths = default_paths(info.family)
    paths.ensure()
    db, warning = open_database(paths.database_file)
    if warning:
        print(tr("UYARI: {warning}", warning=warning), file=sys.stderr)
    return RuleStore(db)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    # Paketlenmis (PyInstaller) surumde ayni exe yardimci surec olarak da calisir.
    if argv and argv[0] == HELPER_FROZEN_FLAG:
        from batcave.helper import main as helper_main

        return helper_main(argv[1:])

    info = detect_platform()
    try:
        require_supported(info)
    except UnsupportedPlatformError as exc:
        print(exc, file=sys.stderr)
        return 2

    paths = default_paths(info.family)
    paths.ensure()
    configure_logging(paths.log_file)
    log.info("%s %s başlıyor: %s", __app_name__, __version__, info.display_name)

    settings = SettingsManager(paths.settings_file)
    settings.load()

    try:
        db, db_warning = open_database(paths.database_file)
    except DatabaseTooNewError as exc:
        log.error("%s", exc)
        print(exc, file=sys.stderr)
        return 2
    events = LogManager(db)
    if db_warning:
        events.record(EventCategory.SYSTEM, db_warning, action=tr("Uyarı"))
    events.prune(settings.settings.log_retention_days)
    if current_privilege(info.family) is PrivilegeLevel.ELEVATED:
        log.warning("GUI yönetici/root olarak çalışıyor; bu gerekli değil ve önerilmez.")

    manager = build_manager(info, RuleStore(db))

    # GUI importu burada: yardimci surec ve testler PySide6 yuklemeden calisabilsin.
    from PySide6.QtWidgets import QApplication

    from batcave.gui.main_window import MainWindow
    from batcave.gui.themes import apply_theme, configure_qt

    configure_qt()
    existing = QApplication.instance()
    app = existing if isinstance(existing, QApplication) else QApplication(sys.argv[:1])
    app.setApplicationName(__app_name__)
    app.setApplicationVersion(__version__)
    apply_theme(app)
    from batcave.gui.branding import app_icon

    app.setWindowIcon(app_icon())

    from batcave.gui.single_instance import SingleInstance

    instance = SingleInstance(parent=app)
    if not instance.acquire():
        log.info("Batcave zaten çalışıyor; mevcut pencere öne getirildi.")
        return 0
    events.record(EventCategory.SYSTEM, tr("Uygulama başladı ({display_name})",
                                           display_name=info.display_name),
                  action=tr("Başlatıldı"))

    from batcave.gui.data.providers import PageProviders
    from batcave.services.autostart import AllUsersAutostart, for_platform

    windows = info.family is OSFamily.WINDOWS
    providers = PageProviders.live(
        manager, settings, events, autostart=for_platform(windows),
        autostart_all_users=AllUsersAutostart(windows, executor_for(info)))
    window = MainWindow(manager, providers=providers)
    # Tepsiye küçültme için: pencere gizlenince uygulama kapanmasın; gerçek kapanışta
    # MainWindow uygulamayı kendisi sonlandırır.
    app.setQuitOnLastWindowClosed(False)
    window.quit_app_on_close = True
    if db_warning:
        from batcave.gui.themes import Status

        window.notifications.notify(tr("Veritabanı yenilendi"), db_warning, Status.WARNING)
    instance.activated.connect(window.restore_from_tray)
    window.show_initial()
    code = app.exec()
    events.record(EventCategory.SYSTEM, tr("Uygulama kapandı"), action=tr("Kapatıldı"))
    return int(code)


if __name__ == "__main__":
    raise SystemExit(main())
