from pathlib import Path

import pytest

from batcave.core.errors import UnsupportedPlatformError
from batcave.core.paths import default_paths
from batcave.core.platform_info import OSFamily, detect_platform, require_supported


def test_detect_linux_reads_os_release(tmp_path: Path) -> None:
    osr = tmp_path / "os-release"
    osr.write_text('NAME="Debian GNU/Linux"\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n')
    info = detect_platform("linux", osr)
    assert info.family is OSFamily.LINUX
    assert info.distro_name == "Debian GNU/Linux 13 (trixie)"
    assert info.is_linux and not info.is_windows


def test_detect_linux_without_os_release(tmp_path: Path) -> None:
    info = detect_platform("linux", tmp_path / "missing")
    assert info.distro_name == "Linux"


def test_detect_windows() -> None:
    info = detect_platform("win32")
    assert info.family is OSFamily.WINDOWS
    assert info.distro_name.startswith("Windows")


def test_unsupported_platform_raises() -> None:
    info = detect_platform("darwin")
    assert info.family is OSFamily.UNSUPPORTED
    with pytest.raises(UnsupportedPlatformError):
        require_supported(info)


def test_paths_linux_xdg() -> None:
    p = default_paths(OSFamily.LINUX, {"HOME": "/home/u", "XDG_CONFIG_HOME": "/cfg"})
    assert p.config_dir == Path("/cfg/batcave")
    assert p.data_dir == Path("/home/u/.local/share/batcave")
    assert p.database_file.name == "batcave.db"


def test_paths_windows() -> None:
    p = default_paths(
        OSFamily.WINDOWS, {"APPDATA": "C:/Users/u/AppData/Roaming", "LOCALAPPDATA": "C:/L"}
    )
    assert p.config_dir == Path("C:/Users/u/AppData/Roaming/Batcave")
    assert p.log_dir == Path("C:/L/Batcave/logs")
