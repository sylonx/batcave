"""Engellenen/izin verilen bağlantı olaylarını firewall günlüğünden içe aktarır.

Gerçek veri kaynağı yoksa olay üretilmez (simülasyon yok); durum ``status()`` ile
kullanıcıya açıkça söylenir.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass

from batcave.backends import packet_log
from batcave.core.platform_info import OSFamily
from batcave.i18n import tr
from batcave.models.event import EventCategory
from batcave.services.firewall_manager import FirewallManager
from batcave.services.log_manager import LogManager

log = logging.getLogger(__name__)

CURSOR_KEY = "linux_journal_cursor"
FIRST_IMPORT_WINDOW_S = 7 * 24 * 3600
WINDOWS_TAIL_LINES = 5000


@dataclass(frozen=True, slots=True)
class LogSourceStatus:
    available: bool                 # bu platformda bir bağlantı günlüğü kaynağı var mı
    needs_prompt: bool              # okumak yetki istemi açar mı
    logging_enabled: bool | None    # Windows: profil günlüğü açık mı; Linux: kayıtlı kural var mı
    can_toggle: bool                # günlük ayarı uygulamadan değiştirilebilir mi (Windows)
    summary: str


@dataclass(frozen=True, slots=True)
class ImportResult:
    read: int
    added: int
    note: str = ""


class ConnectionLogImporter:
    def __init__(self, manager: FirewallManager, log_manager: LogManager,
                 clock: Callable[[], float] = time.time,
                 kernel_log_readable: Callable[[], bool] = packet_log.can_read_kernel_log
                 ) -> None:
        self._manager = manager
        self._log = log_manager
        self._clock = clock
        self._readable = kernel_log_readable
        self._family = manager.platform.family

    # ---- durum ------------------------------------------------------------------------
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
            text += (tr(" Günlük yetki istemeden okunur.") if readable else
                     tr(" Günlüğü okumak yönetici parolası ister (kullanıcınız 'adm' veya "
                     "'systemd-journal' grubunda değil)."))
            return LogSourceStatus(True, not readable, n > 0, False, text)
        if self._family is OSFamily.WINDOWS:
            backend = self._manager.backend
            settings_fn = getattr(backend, "log_settings", None)
            enabled: bool | None = None
            try:
                if settings_fn is not None:
                    s = settings_fn()
                    enabled = bool(s.dropped or s.allowed)
            except Exception as exc:  # noqa: BLE001 - "bilinmiyor" olarak gösterilir
                log.warning("Windows günlük ayarı okunamadı: %s", exc)
            text = tr("Windows Firewall günlüğü (pfirewall.log) profil bazındadır ve kural adı "
                    "içermez. Okumak yönetici onayı (UAC) ister.")
            if enabled is False:
                text += tr(" Günlük şu an kapalı.")
            return LogSourceStatus(True, True, enabled, True, text)
        return LogSourceStatus(False, False, None, False,
                               tr("Bu platformda bağlantı günlüğü desteklenmiyor."))

    # ---- içe aktarma --------------------------------------------------------------------
    def _rule_names(self) -> dict[str, str]:
        return {s.rule.id: s.rule.name for s in self._manager.rules.store.all()
                if s.rule.id is not None}

    def import_new(self, privileged: bool = False) -> ImportResult:
        """Yeni günlük kayıtlarını olay kaydına ekler. ``privileged``: kullanıcı yetki
        istemini onaylamaya hazır (düğmeyle başlatıldı)."""
        backend = self._manager.backend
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
