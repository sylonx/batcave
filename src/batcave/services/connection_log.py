"""Engellenen/izin verilen bağlantı olaylarını firewall günlüğünden içe aktarır.

Gerçek veri kaynağı yoksa olay üretilmez (simülasyon yok); durum ``status()`` ile
kullanıcıya açıkça söylenir.
"""

from __future__ import annotations

import copy
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from batcave.backends import log_export, nft, packet_log
from batcave.core.platform_info import OSFamily
from batcave.i18n import tr
from batcave.models.event import EventCategory
from batcave.models.firewall import Action, FirewallRule
from batcave.services.firewall_manager import FirewallManager
from batcave.services.log_manager import LogManager

log = logging.getLogger(__name__)

CURSOR_KEY = "linux_journal_cursor"
LINUX_EXPORT_KEY = "linux_export_position"
WINDOWS_EXPORT_KEY = "windows_export_position"
FIRST_IMPORT_WINDOW_S = 7 * 24 * 3600
WINDOWS_TAIL_LINES = 5000


@dataclass(frozen=True, slots=True)
class LogSourceStatus:
    available: bool
    needs_prompt: bool
    logging_enabled: bool | None
    can_toggle: bool
    summary: str
    auto: bool = False
    auto_installable: bool = False


@dataclass(frozen=True, slots=True)
class ImportResult:
    read: int
    added: int
    note: str = ""


class ConnectionLogImporter:
    def __init__(self, manager: FirewallManager, log_manager: LogManager,
                 clock: Callable[[], float] = time.time,
                 kernel_log_readable: Callable[[], bool] = packet_log.can_read_kernel_log,
                 linux_export_file: Path = log_export.LINUX_LOG_FILE,
                 linux_export_installed: Callable[[], bool] = log_export.linux_installed,
                 windows_export_file: Callable[[], Path] = log_export.windows_log_file,
                 ) -> None:
        self._manager = manager
        self._log = log_manager
        self._clock = clock
        self._readable = kernel_log_readable
        self._family = manager.platform.family
        self._linux_file = linux_export_file
        self._linux_installed = linux_export_installed
        self._windows_file = windows_export_file

    def _windows_settings(self) -> packet_log.WindowsLogSettings | None:
        fn = getattr(self._manager.backend, "log_settings", None)
        if fn is None:
            return None
        try:
            settings: packet_log.WindowsLogSettings = fn()
        except Exception as exc:  # noqa: BLE001
            log.warning("Windows günlük ayarı okunamadı: %s", exc)
            return None
        return settings

    def _windows_file_readable(self) -> bool:
        try:
            with self._windows_file().open("rb") as fh:
                fh.read(1)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        return True

    def auto_ready(self) -> bool:
        """Engellenenler yetki istemeden okunabiliyor mu (otomatik okuma kurulu mu)?"""
        if self._family is OSFamily.LINUX:
            return self._linux_installed() or self._readable()
        if self._family is OSFamily.WINDOWS:
            s = self._windows_settings()
            return s is not None and s.dropped and log_export.windows_installed(
                s.files, self._windows_file())
        return False

    def unlogged_block_rules(self) -> list[FirewallRule]:
        """Linux: kaydı kapalı, etkin Batcave engelleme kuralları (engellenenler görünmez)."""
        if self._family is not OSFamily.LINUX:
            return []
        return [s.rule for s in self._manager.rules.store.all()
                if s.rule.enabled and s.rule.action is Action.BLOCK and not s.rule.log
                and s.rule.id is not None]

    def enable_block_logging(self) -> int:
        """Kaydı kapalı engelleme kurallarında kaydı açar (yalnızca Batcave kuralları)."""
        count = 0
        for rule in self.unlogged_block_rules():
            assert rule.id is not None
            updated = copy.copy(rule)
            updated.log = True
            self._manager.rules.update(rule.id, updated)
            count += 1
        return count

    def install_auto(self) -> None:
        """Otomatik okumayı kurar (bir kez yönetici izni ister; kullanıcı onayıyla)."""
        installer = getattr(self._manager.backend, "install_log_export", None)
        if installer is None:
            raise packet_log.PacketLogError(tr("Bu platformda otomatik okuma kurulamaz."))
        installer()
        self._log.record(EventCategory.SYSTEM, tr("Engellenen bağlantılar için otomatik "
                                                  "okuma kuruldu"), action=tr("Günlük ayarı"))

    def uninstall_auto(self) -> None:
        remover = getattr(self._manager.backend, "uninstall_log_export", None)
        if remover is None:
            raise packet_log.PacketLogError(tr("Bu platformda otomatik okuma kurulamaz."))
        remover()
        self._log.record(EventCategory.SYSTEM, tr("Engellenen bağlantılar için otomatik "
                                                  "okuma kaldırıldı"), action=tr("Günlük ayarı"))

    def _logged_rules(self) -> int:
        return sum(1 for s in self._manager.rules.store.all() if s.rule.log and s.rule.enabled)

    def status(self) -> LogSourceStatus:
        if self._family is OSFamily.LINUX:
            n = self._logged_rules()
            readable = self._readable()
            text = (tr("{n} Batcave kuralı eşleşen yeni bağlantıları kernel günlüğüne yazıyor.",
                       n=n)
                    if n else tr("Hiçbir kuralda kayıt açık değil. Kural penceresinde "
                    "'Eşleşen bağlantıları kaydet' seçeneğini açın."))
            installed = self._linux_installed()
            auto = installed and self._linux_file.is_file()
            if auto:
                text += tr(" Kayıtlar otomatik okunur.")
            elif installed:
                text += tr(" Otomatik okuma kurulu ama çalışmıyor (kayıt dosyası oluşmadı). "
                           "Onarmak için yeniden kurun.")
            elif readable:
                text += tr(" Günlük yetki istemeden okunur.")
            else:
                text += tr(" Otomatik okuma kurulu değil: şimdilik günlüğü okumak yönetici "
                           "parolası ister.")
            return LogSourceStatus(True, not (auto or readable), n > 0, False, text,
                                   auto=auto or (readable and not installed),
                                   auto_installable=not auto)
        if self._family is OSFamily.WINDOWS:
            s = self._windows_settings()
            enabled = None if s is None else bool(s.dropped or s.allowed)
            auto = self.auto_ready()
            text = tr("Windows Firewall günlüğü (pfirewall.log) profil bazındadır ve kural adı "
                      "içermez.")
            readable = self._windows_file_readable()
            if auto and not readable:
                text += tr(" Otomatik okuma kurulu ama günlük dosyası okunamıyor. Okuma iznini "
                           "kalıcı hale getirmek için yeniden kurun.")
            elif auto:
                text += tr(" Engellenen bağlantılar otomatik okunur.")
            else:
                text += tr(" Otomatik okuma kurulu değil: şimdilik okumak yönetici onayı (UAC) "
                           "ister.")
                if enabled is False:
                    text += tr(" Günlük şu an kapalı.")
            return LogSourceStatus(True, not auto, enabled, True, text, auto=auto,
                                   auto_installable=not (auto and readable))
        return LogSourceStatus(False, False, None, False,
                               tr("Bu platformda bağlantı günlüğü desteklenmiyor."))

    def _rule_names(self) -> dict[str, str]:
        return {s.rule.id: s.rule.name for s in self._manager.rules.store.all()
                if s.rule.id is not None}

    def import_new(self, privileged: bool = False) -> ImportResult:
        """Yeni günlük kayıtlarını olay kaydına ekler. ``privileged``: kullanıcı yetki
        istemini onaylamaya hazır (düğmeyle başlatıldı)."""
        backend = self._manager.backend
        if self._family is OSFamily.LINUX and self._linux_installed():
            return self._import_linux_export()
        if self._family is OSFamily.WINDOWS and self.auto_ready():
            return self._import_windows_export()
        if self._family is OSFamily.LINUX:
            reader = getattr(backend, "read_packet_log", None)
            if reader is None:
                return ImportResult(0, 0, tr("Bu backend günlük okumayı desteklemiyor."))
            need_prompt = not self._readable()
            if need_prompt and not privileged:
                return ImportResult(0, 0, tr("Günlüğü okumak yetki gerektiriyor."))
            cursor = self._log.get_meta(CURSOR_KEY)
            since = int(self._clock() - FIRST_IMPORT_WINDOW_S)
            entries = reader(cursor, since, need_prompt)
            names = self._rule_names()
            events = [e for e in (packet_log.parse_nft_log(x, names) for x in entries) if e]
            added = self._log.add(events)
            if entries:
                self._log.set_meta(CURSOR_KEY, entries[-1].cursor)
            return ImportResult(len(entries), added)
        if self._family is OSFamily.WINDOWS:
            reader = getattr(backend, "read_firewall_log", None)
            if reader is None:
                return ImportResult(0, 0, tr("Bu backend günlük okumayı desteklemiyor."))
            if not privileged:
                return ImportResult(0, 0, tr("Windows günlüğünü okumak yönetici onayı ister."))
            lines = reader(WINDOWS_TAIL_LINES)
            events = packet_log.parse_pfirewall(lines)
            added = self._log.add(events)
            return ImportResult(len(events), added)
        return ImportResult(0, 0, tr("Bu platformda bağlantı günlüğü yok."))

    def _import_linux_export(self) -> ImportResult:
        text, position = log_export.read_new(self._linux_file,
                                             self._log.get_meta(LINUX_EXPORT_KEY))
        entries = [e for e in packet_log.parse_journal_json(text)
                   if nft.LOG_PREFIX in e.message]
        names = self._rule_names()
        events = [e for e in (packet_log.parse_nft_log(x, names) for x in entries) if e]
        added = self._log.add(events)
        if position:
            self._log.set_meta(LINUX_EXPORT_KEY, position)
        return ImportResult(len(entries), added)

    def _import_windows_export(self) -> ImportResult:
        path = self._windows_file()
        stored = self._log.get_meta(WINDOWS_EXPORT_KEY)
        try:
            rotated = log_export.read_rotated(path.with_name(path.name + ".old"), stored)
            text, position = log_export.read_new(path, stored)
        except PermissionError:
            return ImportResult(0, 0, tr("Günlük şu an okunamıyor; Batcave'in izin görevi en "
                                         "geç bir dakika içinde okuma iznini yeniler."))
        text = rotated + text
        lines = [ln for ln in text.splitlines(keepends=True) if not ln.startswith("#")]
        events = packet_log.parse_pfirewall(log_export.header_lines(path) + lines)
        added = self._log.add(events)
        if position:
            self._log.set_meta(WINDOWS_EXPORT_KEY, position)
        return ImportResult(len(events), added)

    def set_windows_logging(self, dropped: bool | None, allowed: bool | None) -> None:
        setter = getattr(self._manager.backend, "set_firewall_logging", None)
        if setter is None or self._family is not OSFamily.WINDOWS:
            raise packet_log.PacketLogError(tr("Yalnızca Windows'ta kullanılabilir."))
        setter(dropped, allowed)
        parts = []
        if dropped is not None:
            parts.append(tr("engellenenler {v0}", v0=tr("açık") if dropped else tr("kapalı")))
        if allowed is not None:
            parts.append(tr("izin verilenler {v0}", v0=tr('açık') if allowed else tr('kapalı')))
        self._log.record(EventCategory.FIREWALL_STATUS,
                         tr("Windows Firewall günlüğü değiştirildi: ") + ", ".join(parts),
                         action=tr("Günlük ayarı"))
