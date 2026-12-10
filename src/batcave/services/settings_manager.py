"""Kullanıcı ayarlari (JSON, kullanıcı dizininde)."""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any

from batcave.i18n import LANGUAGES, tr

log = logging.getLogger(__name__)


#: Grafik geçmişi seçenekleri (saniye, metin olarak saklanır).
HISTORY_WINDOWS = ("300", "900", "1800", "3600")
BOOL_FIELDS = ("minimize_to_tray", "animations", "sidebar_collapsed", "notify_blocked",
               "notify_rule_change", "desktop_notifications", "start_on_login",
               "start_on_login_all_users",
               "start_minimized")


@dataclass(slots=True)
class Settings:
    theme: str = "dark"
    language: str = "tr"
    refresh_interval_ms: int = 2000
    confirm_critical_actions: bool = True
    #: Bu süreden eski olaylar silinir (ürün Phase 7)
    log_retention_days: int = 30
    # v0.3.0: tepsi, başlangıç, bildirim ve görünüm tercihleri
    minimize_to_tray: bool = False
    animations: bool = True
    sidebar_collapsed: bool = False
    notify_blocked: bool = True
    notify_rule_change: bool = True
    desktop_notifications: bool = False
    history_window: str = "300"
    start_on_login: bool = False
    start_on_login_all_users: bool = False
    start_minimized: bool = False

    def validate(self) -> None:
        if self.theme not in {"dark"}:
            raise ValueError(tr("geçersiz tema: {theme}", theme=self.theme))
        if self.language not in LANGUAGES:
            raise ValueError(tr("desteklenmeyen dil: {language}", language=self.language))
        if not 500 <= self.refresh_interval_ms <= 60_000:
            raise ValueError(tr("refresh_interval_ms 500-60000 arasında olmalı"))
        if isinstance(self.log_retention_days, bool) or not isinstance(
                self.log_retention_days, int) or not 1 <= self.log_retention_days <= 365:
            raise ValueError(tr("log_retention_days 1-365 arasında olmalı"))
        for name in BOOL_FIELDS:
            if not isinstance(getattr(self, name), bool):
                raise ValueError(tr("{name} açık/kapalı olmalı", name=name))
        if self.history_window not in HISTORY_WINDOWS:
            raise ValueError(tr("geçersiz grafik geçmişi: {value}", value=self.history_window))
        if self.confirm_critical_actions is not True:
            # Kritik islemlerde onay her zaman zorunlu (guvenlik ilkesi).
            raise ValueError(tr("confirm_critical_actions kapatılamaz"))


class SettingsManager:
    def __init__(self, path: Path) -> None:
        self._path = path
        self.settings = Settings()

    @property
    def path(self) -> Path:
        return self._path

    def load(self) -> Settings:
        if not self._path.exists():
            self.settings = Settings()
            return self.settings
        try:
            raw: Any = json.loads(self._path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError(tr("ayar dosyası bir nesne olmalı"))
            known = {f.name for f in fields(Settings)}
            candidate = Settings(**{k: v for k, v in raw.items() if k in known})
            candidate.validate()
        except (OSError, ValueError, TypeError) as exc:
            backup = self._path.with_suffix(".json.bak")
            log.warning(
                "Ayar dosyası bozuk (%s); varsayılanlar kullanılıyor, yedek: %s", exc, backup
            )
            self._path.replace(backup)
            candidate = Settings()
        self.settings = candidate
        return candidate

    def save(self) -> None:
        self.settings.validate()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(asdict(self.settings), indent=2), encoding="utf-8")
        tmp.replace(self._path)  # atomik yazma
