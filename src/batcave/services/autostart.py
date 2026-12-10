"""Oturum açılınca başlatma (Ayarlar > Başlangıç). Yalnızca kullanıcının kendi kaydı.

* Linux: XDG autostart, ``~/.config/autostart/batcave.desktop``. Dosyada
  ``X-Batcave-Autostart=true`` işareti bulunur; işareti olmayan (kullanıcının kendi
  yazdığı) bir dosyanın üzerine yazılmaz ve silinmez.
* Windows: ``HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run`` altında
  ``Batcave`` değeri. Yönetici izni gerekmez.

Tüm kullanıcılar için (``AllUsersAutostart``): Linux ``/etc/xdg/autostart/batcave.desktop``,
Windows ``HKLM\\...\\Run``. Durum yetkisiz okunur; yazma yalnızca yetkili yardımcı
süreçte, sabit bir işlemle yapılır (başlatılacak komutu GUI değil yardımcı süreç belirler).

Firewall yapılandırmasıyla ilgisi yoktur; hata olursa ``OSError`` yükseltilir ve
ayar kaydedilmez (sessizce yutulmaz).
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Protocol

from batcave.i18n import tr

MARKER = "X-Batcave-Autostart=true"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "Batcave"
SYSTEM_XDG_DIR = Path("/etc/xdg")


class Autostart(Protocol):
    location: str

    def is_enabled(self) -> bool: ...
    def set_enabled(self, enabled: bool) -> None: ...


def launch_command() -> list[str]:
    """Bu kurulumu yeniden başlatan komut (paketli exe ya da ``python -m batcave``)."""
    exe = Path(sys.executable)
    if getattr(sys, "frozen", False):
        if sys.platform != "win32":
            link = Path("/usr/bin/batcave")  # .deb paketi bu bağlantıyı kurar
            try:
                if link.resolve() == exe.resolve():
                    return [str(link)]
            except OSError:
                pass
        return [str(exe)]
    if sys.platform == "win32":
        pythonw = exe.with_name("pythonw.exe")  # konsol penceresi açılmasın
        if pythonw.exists():
            exe = pythonw
    return [str(exe), "-m", "batcave"]


_DESKTOP_RESERVED = set(' \t\n"\'\\><~|&;$*?#()`')


def desktop_exec(argv: Sequence[str]) -> str:
    """Desktop Entry ``Exec`` satırı (spec: ayrılmış karakter içeren argüman tırnaklanır)."""
    parts = []
    for arg in argv:
        if any(c in _DESKTOP_RESERVED for c in arg) or not arg:
            escaped = "".join("\\" + c if c in '"`$\\' else c for c in arg)
            parts.append(f'"{escaped}"')
        else:
            parts.append(arg)
    # Desktop dosyasında ters bölü bir kez daha kaçırılır; % alan kodu sayılmasın.
    return " ".join(parts).replace("\\", "\\\\").replace("%", "%%")


def _xdg_config_home() -> Path:
    env = os.environ.get("XDG_CONFIG_HOME")
    return Path(env) if env and Path(env).is_absolute() else Path.home() / ".config"


class LinuxAutostart:
    def __init__(self, config_home: Path | None = None,
                 command: Sequence[str] | None = None) -> None:
        """``config_home``: kullanıcı için ``~/.config``, herkes için ``/etc/xdg``."""
        self.path = (config_home or _xdg_config_home()) / "autostart" / "batcave.desktop"
        self._command = list(command) if command is not None else launch_command()
        self.location = str(self.path)

    def _ours(self) -> bool | None:
        """None: dosya yok; True: Batcave yazmış; False: başkasının dosyası."""
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        return MARKER in text.splitlines()

    def is_enabled(self) -> bool:
        return self._ours() is True

    def entry_text(self) -> str:
        return "\n".join((
            "[Desktop Entry]",
            "Type=Application",
            "Name=Batcave",
            "Comment=" + tr("Batcave güvenlik duvarı"),
            "Exec=" + desktop_exec(self._command),
            "Icon=batcave",
            "Terminal=false",
            "X-GNOME-Autostart-enabled=true",
            MARKER,
            "",
        ))

    def set_enabled(self, enabled: bool) -> None:
        ours = self._ours()
        if ours is False:
            raise OSError(tr("{path} Batcave tarafından oluşturulmamış; dosyaya dokunulmadı.",
                             path=self.path))
        if not enabled:
            if ours:
                self.path.unlink()
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".desktop.tmp")
        tmp.write_text(self.entry_text(), encoding="utf-8")
        tmp.chmod(0o644)  # /etc/xdg altında herkes okuyabilmeli
        tmp.replace(self.path)


class RegistryOps(Protocol):
    def read(self) -> str | None: ...
    def write(self, value: str) -> None: ...
    def delete(self) -> None: ...


class WinregRunKey:  # pragma: no cover - Windows
    """HKCU (veya ``machine=True`` ile HKLM) Run anahtarındaki ``Batcave`` değeri."""

    def __init__(self, machine: bool = False) -> None:
        self.machine = machine

    def _hive(self) -> int:
        if sys.platform != "win32":
            raise OSError(tr("Windows kayıt defteri yalnızca Windows'ta kullanılabilir."))
        import winreg

        return winreg.HKEY_LOCAL_MACHINE if self.machine else winreg.HKEY_CURRENT_USER

    def read(self) -> str | None:
        if sys.platform != "win32":
            raise OSError(tr("Windows kayıt defteri yalnızca Windows'ta kullanılabilir."))
        import winreg

        try:
            with winreg.OpenKey(self._hive(), RUN_KEY) as key:
                value, _ = winreg.QueryValueEx(key, RUN_VALUE)
        except FileNotFoundError:
            return None
        return str(value)

    def write(self, value: str) -> None:
        if sys.platform != "win32":
            raise OSError(tr("Windows kayıt defteri yalnızca Windows'ta kullanılabilir."))
        import winreg

        with winreg.CreateKeyEx(self._hive(), RUN_KEY, 0,
                                winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, RUN_VALUE, 0, winreg.REG_SZ, value)

    def delete(self) -> None:
        if sys.platform != "win32":
            raise OSError(tr("Windows kayıt defteri yalnızca Windows'ta kullanılabilir."))
        import winreg

        with winreg.OpenKey(self._hive(), RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, RUN_VALUE)


class WindowsAutostart:
    def __init__(self, registry: RegistryOps | None = None,
                 command: Sequence[str] | None = None, machine: bool = False) -> None:
        self._registry = registry or WinregRunKey(machine)
        self._command = list(command) if command is not None else launch_command()
        self.location = ("HKLM\\" if machine else "HKCU\\") + RUN_KEY + "\\" + RUN_VALUE

    def command_line(self) -> str:
        return subprocess.list2cmdline(self._command)

    def is_enabled(self) -> bool:
        return self._registry.read() is not None

    def set_enabled(self, enabled: bool) -> None:
        if enabled:
            self._registry.write(self.command_line())
        elif self._registry.read() is not None:
            self._registry.delete()


def for_platform(windows: bool) -> Autostart:
    return WindowsAutostart() if windows else LinuxAutostart()


def system_autostart(windows: bool) -> Autostart:
    """Tüm kullanıcılar için kayıt (yazmak yönetici ister; yardımcı süreçte kullanılır)."""
    return WindowsAutostart(machine=True) if windows else LinuxAutostart(SYSTEM_XDG_DIR)


class AllUsersAutostart:
    """Tüm kullanıcılar için başlatma: okuma yerel, yazma yetkili yardımcı süreçle."""

    def __init__(self, windows: bool,
                 executor: Callable[[str, dict[str, Any]], dict[str, Any]],
                 reader: Autostart | None = None) -> None:
        self._reader = reader or system_autostart(windows)
        self._operation = ("windows" if windows else "linux") + ".set_autostart_all_users"
        self._executor = executor
        self.location = self._reader.location

    def is_enabled(self) -> bool:
        return self._reader.is_enabled()

    def set_enabled(self, enabled: bool) -> None:
        try:
            self._executor(self._operation, {"enabled": bool(enabled)})
        except OSError:
            raise
        except Exception as exc:  # noqa: BLE001 - ayar kaydedilmez, nedeni gösterilir
            raise OSError(str(exc)) from exc

