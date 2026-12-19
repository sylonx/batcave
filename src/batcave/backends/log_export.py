"""Engellenen bağlantı kayıtlarını yetki istemeden okunabilir hale getirir (kullanıcı onayıyla).

Linux: ``batcave-logd.service`` yalnızca Batcave önekli kernel günlüğü satırlarını
(``journalctl -k -f --grep=BCV:``) ``/var/log/batcave/packets.jsonl`` dosyasına yazar.
Dosyada yalnızca ileti, zaman ve günlük konumu bulunur; herkes okuyabilir (0644). Servis
günde bir yeniden başlar ve dosyayı sıfırlar, dosya büyümez. Servis Python ya da
kullanıcının yazabildiği bir dosyayı çalıştırmaz.

Windows: Windows Güvenlik Duvarı profil günlüğü ``%ProgramData%\\Batcave\\firewall-log``
klasörüne alınır; klasöre güvenlik duvarı servisi yazar, kullanıcılar yalnızca okur.
Engellenen bağlantı kaydı açılır. Kaldırınca günlük yolu Windows varsayılanına döner.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from batcave.backends import linux_boot, nft
from batcave.core.errors import BatcaveError
from batcave.i18n import tr

LINUX_UNIT_NAME = "batcave-logd.service"
LINUX_UNIT_PATH = Path("/etc/systemd/system") / LINUX_UNIT_NAME
LINUX_LOG_FILE = Path("/var/log/batcave/packets.jsonl")
JOURNALCTL_CANDIDATES = ("/usr/bin/journalctl", "/bin/journalctl")

WINDOWS_LOG_DIR_NAME = "firewall-log"
WINDOWS_LOG_FILE_NAME = "pfirewall.log"
WINDOWS_DEFAULT_LOG = r"%systemroot%\system32\LogFiles\Firewall\pfirewall.log"
WINDOWS_LOG_SIZE_KB = 4096


class LogExportError(BatcaveError):
    """Otomatik kayıt okuma kurulamadı/kaldırılamadı."""


@dataclass(frozen=True, slots=True)
class LinuxLogPaths:
    unit: Path = LINUX_UNIT_PATH
    log_file: Path = LINUX_LOG_FILE


LINUX_DEFAULT = LinuxLogPaths()


def journalctl_path() -> str:
    exe = next((c for c in JOURNALCTL_CANDIDATES if Path(c).is_file()), None)
    if exe is None:
        raise LogExportError(tr("journalctl bulunamadı."))
    return exe


def linux_unit_text(journalctl: str, paths: LinuxLogPaths | None = None) -> str:
    paths = paths or LINUX_DEFAULT
    if journalctl not in JOURNALCTL_CANDIDATES:
        raise LogExportError(tr("Güvenilmeyen journalctl yolu: {path}", path=journalctl))
    exec_start = " ".join((journalctl, "-k", "-f", "-o", "json", "--output-fields=MESSAGE",
                           "--no-pager", "--since=now", f"--grep={nft.LOG_PREFIX}"))
    return f"""[Unit]
Description=Batcave: engellenen baglanti kayitlarini okunabilir dosyaya aktar
Documentation=https://github.com/sylonx/batcave
After=systemd-journald.service

[Service]
Type=simple
ExecStart={exec_start}
StandardOutput=truncate:{paths.log_file.as_posix()}
StandardError=journal
LogsDirectory={paths.log_file.parent.name}
LogsDirectoryMode=0755
UMask=0022
RuntimeMaxSec=1d
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateNetwork=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX

[Install]
WantedBy=multi-user.target
"""


def linux_installed(paths: LinuxLogPaths | None = None) -> bool:
    paths = paths or LINUX_DEFAULT
    return paths.unit.is_file()


def linux_readable(paths: LinuxLogPaths | None = None) -> bool:
    paths = paths or LINUX_DEFAULT
    return paths.log_file.is_file() and os.access(paths.log_file, os.R_OK)


def ensure_log_dir(paths: LinuxLogPaths | None = None) -> None:
    """systemd çıktı dosyasını LogsDirectory oluşturulmadan açar; klasör önceden var olmalı."""
    paths = paths or LINUX_DEFAULT
    folder = paths.log_file.parent
    folder.mkdir(mode=0o755, parents=True, exist_ok=True)
    os.chmod(folder, 0o755)  # noqa: S103


def linux_install(paths: LinuxLogPaths | None = None,
                  systemctl: Callable[..., None] | None = None,
                  journalctl: str | None = None) -> None:
    paths = paths or LINUX_DEFAULT
    run = systemctl or linux_boot._systemctl
    text = linux_unit_text(journalctl or journalctl_path(), paths)
    ensure_log_dir(paths)
    linux_boot._write_private(paths.unit, text, 0o644)
    try:
        run("daemon-reload")
        run("enable", "--now", LINUX_UNIT_NAME)
        run("restart", LINUX_UNIT_NAME)
    except BaseException:
        paths.unit.unlink(missing_ok=True)
        raise


def linux_uninstall(paths: LinuxLogPaths | None = None,
                    systemctl: Callable[..., None] | None = None) -> bool:
    paths = paths or LINUX_DEFAULT
    run = systemctl or linux_boot._systemctl
    if not linux_installed(paths):
        return False
    run("disable", "--now", LINUX_UNIT_NAME)
    paths.unit.unlink(missing_ok=True)
    paths.log_file.unlink(missing_ok=True)
    run("daemon-reload")
    return True


def windows_log_dir(program_data: str | None = None) -> Path:
    base = program_data or os.environ.get("ProgramData") or r"C:\ProgramData"
    return Path(base) / "Batcave" / WINDOWS_LOG_DIR_NAME


def windows_log_file(program_data: str | None = None) -> Path:
    return windows_log_dir(program_data) / WINDOWS_LOG_FILE_NAME


def icacls_argv(icacls: str, directory: Path) -> list[str]:
    """Klasör izinleri: SYSTEM ve Yöneticiler tam, güvenlik duvarı servisi yazar,
    Kullanıcılar yalnızca okur. Devralınan izinler kaldırılır."""
    return [icacls, str(directory), "/inheritance:r",
            "/grant:r", "*S-1-5-18:(OI)(CI)F",
            "/grant:r", "*S-1-5-32-544:(OI)(CI)F",
            "/grant:r", "NT SERVICE\\mpssvc:(OI)(CI)M",
            "/grant:r", "*S-1-5-32-545:(OI)(CI)RX"]


def netsh_log_argv(netsh: str, log_file: str) -> list[list[str]]:
    return [
        [netsh, "advfirewall", "set", "allprofiles", "logging", "filename", log_file],
        [netsh, "advfirewall", "set", "allprofiles", "logging", "maxfilesize",
         str(WINDOWS_LOG_SIZE_KB)],
        [netsh, "advfirewall", "set", "allprofiles", "logging", "droppedconnections",
         "enable"],
    ]


def windows_restore_argv(netsh: str) -> list[list[str]]:
    return [[netsh, "advfirewall", "set", "allprofiles", "logging", "filename",
             WINDOWS_DEFAULT_LOG]]


Runner = Callable[..., "subprocess.CompletedProcess[str]"]


def run_checked(argvs: list[list[str]], runner: Runner = subprocess.run) -> None:
    for argv in argvs:
        res = runner(argv, capture_output=True, text=True, timeout=30, check=False)
        if res.returncode != 0:
            raise LogExportError((res.stdout or res.stderr or argv[0]).strip()[:300])


def windows_installed(files: tuple[str, ...], target: Path | None = None) -> bool:
    """Tüm profillerin günlüğü Batcave klasörüne mi yazıyor?"""
    want = os.path.normcase(str(target or windows_log_file()))
    return bool(files) and all(os.path.normcase(f) == want for f in files)


MAX_READ_BYTES = 2 * 1024 * 1024


def read_new(path: Path, position: str | None) -> tuple[str, str]:
    """Dosyanın son okumadan sonra eklenen tam satırları ve yeni konum (``ino:offset``).

    Dosya değişmiş (yeniden oluşturulmuş) ya da küçülmüşse baştan okunur. Windows güvenlik
    duvarı günlüğünde kalıcı boş (NUL) bayt bölgeleri olabilir; bunlar atlanır."""
    try:
        st = path.stat()
    except FileNotFoundError:
        return "", position or ""
    ino, offset = st.st_ino, 0
    if position:
        try:
            old_ino, old_offset = (int(x) for x in position.split(":", 1))
        except ValueError:
            old_ino, old_offset = -1, 0
        if old_ino == ino and 0 <= old_offset <= st.st_size:
            offset = old_offset
    with path.open("rb") as fh:
        fh.seek(offset)
        data = fh.read(MAX_READ_BYTES)
    end = data.rfind(b"\n")
    if end < 0:
        return "", f"{ino}:{offset}"
    chunk = data[:end + 1]
    text = chunk.replace(b"\x00", b"").decode("utf-8", "replace")
    return text, f"{ino}:{offset + len(chunk)}"


def read_rotated(old_path: Path, position: str | None) -> str:
    """Dosya döndüyse (eski dosya ``.old`` adını aldıysa) eski dosyada kalan satırlar."""
    if not position:
        return ""
    try:
        ino = old_path.stat().st_ino
    except FileNotFoundError:
        return ""
    if position.split(":", 1)[0] != str(ino):
        return ""
    return read_new(old_path, position)[0]


def header_lines(path: Path, limit: int = 8) -> list[str]:
    """pfirewall.log başlığı (``#Fields:`` sütun sırası için)."""
    out: list[str] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for _ in range(limit):
                line = fh.readline()
                if not line or not line.startswith("#"):
                    break
                out.append(line)
    except FileNotFoundError:
        pass
    return out
