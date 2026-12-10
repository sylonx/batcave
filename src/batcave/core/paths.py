"""Kullaniciya özel ayar/veri/log dizinleri. Yönetici yetkisi gerektirmez."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from batcave.core.platform_info import OSFamily

APP_DIR_NAME = "Batcave"


@dataclass(frozen=True, slots=True)
class AppPaths:
    config_dir: Path
    data_dir: Path
    log_dir: Path

    @property
    def settings_file(self) -> Path:
        return self.config_dir / "settings.json"

    @property
    def database_file(self) -> Path:
        return self.data_dir / "batcave.db"

    @property
    def log_file(self) -> Path:
        return self.log_dir / "batcave.log"

    def ensure(self) -> None:
        for d in (self.config_dir, self.data_dir, self.log_dir):
            d.mkdir(parents=True, exist_ok=True)


def default_paths(family: OSFamily, env: dict[str, str] | None = None) -> AppPaths:
    env = dict(os.environ) if env is None else env
    home = Path(env.get("HOME") or env.get("USERPROFILE") or Path.home())

    if family is OSFamily.WINDOWS:
        roaming = Path(env.get("APPDATA") or home / "AppData" / "Roaming")
        local = Path(env.get("LOCALAPPDATA") or home / "AppData" / "Local")
        return AppPaths(
            config_dir=roaming / APP_DIR_NAME,
            data_dir=local / APP_DIR_NAME,
            log_dir=local / APP_DIR_NAME / "logs",
        )

    name = APP_DIR_NAME.lower()
    config = Path(env.get("XDG_CONFIG_HOME") or home / ".config") / name
    data = Path(env.get("XDG_DATA_HOME") or home / ".local" / "share") / name
    state = Path(env.get("XDG_STATE_HOME") or home / ".local" / "state") / name
    return AppPaths(config_dir=config, data_dir=data, log_dir=state / "logs")
