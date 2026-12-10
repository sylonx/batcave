"""Firewall bağlantı günlükleri: okuma (yetkili/yetkisiz) ve ayrıştırma.

Linux: Batcave kurallarındaki nft ``log`` eşlikçisi kernel günlüğüne
``BCV:<id>:<A|B> IN=.. OUT=.. SRC=.. DST=.. PROTO=.. SPT=.. DPT=..`` yazar; journald'dan
``journalctl -k -o json`` ile okunur (shell yok, sabit argümanlar).

Windows: Windows Defender Firewall profil günlüğü (pfirewall.log, W3C biçimi). Kural adı
içermez. Dosya yalnızca yöneticiler tarafından okunabilir; okuma yetkili yardımcı
süreçte yapılır. Günlüğü açmak Windows ayarını değiştirir: yalnızca kullanıcı onayıyla.
"""

from __future__ import annotations

import json
import os
import re
import subprocess  # noqa: S404 - argv listesiyle, shell olmadan
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from batcave.backends import nft
from batcave.core.errors import BatcaveError, ValidationError
from batcave.models.event import EventCategory, EventRecord, fingerprint

JOURNAL_GROUPS = frozenset({"adm", "systemd-journal", "wheel"})
TRUSTED_BIN_DIRS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
MAX_ENTRIES = 5000
MAX_WINDOWS_LINES = 20000
JOURNAL_TIMEOUT_S = 30
_CURSOR_RE = re.compile(r"^[A-Za-z0-9=;_\-]{1,512}$")
_KV_RE = re.compile(r"\b([A-Z]+)=(\S*)")
_ID_RE = re.compile(rf"{re.escape(nft.LOG_PREFIX)}([0-9a-f]{{12}}):([AB])\b")

Runner = Callable[..., "subprocess.CompletedProcess[str]"]


class PacketLogError(BatcaveError):
    """Günlük okunamadı."""


@dataclass(frozen=True, slots=True)
class JournalEntry:
    ts_us: int
    message: str
    cursor: str


# ---- ayrıştırma (saf fonksiyonlar, test edilir) ------------------------------------------


def _direction_text(inbound: bool, blocked: bool) -> str:
    if blocked:
        return "Gelen bağlantı engellendi" if inbound else "Giden bağlantı engellendi"
    return "Gelen bağlantıya izin verildi" if inbound else "Giden bağlantıya izin verildi"


def parse_nft_log(entry: JournalEntry, rule_names: dict[str, str]) -> EventRecord | None:
    """Kernel günlüğü satırından olay. Batcave öneki yoksa ``None``."""
    m = _ID_RE.search(entry.message)
    if m is None:
        return None
    rule_id, verdict = m.group(1), m.group(2)
    kv = dict(_KV_RE.findall(entry.message[m.end():]))
    blocked = verdict == "B"
    inbound = bool(kv.get("IN"))
    port_text = kv.get("DPT", "")
    proto = kv.get("PROTO", "")
    return EventRecord(
        time=datetime.fromtimestamp(entry.ts_us / 1_000_000, UTC),
        category=EventCategory.BLOCKED if blocked else EventCategory.ALLOWED,
        message=_direction_text(inbound, blocked),
        action="Engellendi" if blocked else "İzin verildi",
        source=kv.get("SRC", ""),
        destination=kv.get("DST", ""),
        port=int(port_text) if port_text.isdigit() else None,
        protocol=proto if proto.isalnum() else "",
        rule=rule_names.get(rule_id, f"Batcave kuralı {rule_id}"),
        detail=f"Arayüz: {kv.get('IN') or kv.get('OUT') or '-'} · nftables (Batcave tablosu)",
        fingerprint=fingerprint("nft", entry.ts_us, entry.message),
    )


WINDOWS_DEFAULT_FIELDS = ("date", "time", "action", "protocol", "src-ip", "dst-ip", "src-port",
                          "dst-port", "size", "tcpflags", "tcpsyn", "tcpack", "tcpwin",
                          "icmptype", "icmpcode", "info", "path")


def parse_pfirewall(lines: Iterable[str]) -> list[EventRecord]:
    """pfirewall.log satırlarından olaylar. Zamanlar yerel saattir (Windows böyle yazar)."""
    fields: tuple[str, ...] = WINDOWS_DEFAULT_FIELDS
    out = []
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#Fields:"):
                fields = tuple(line[len("#Fields:"):].split())
            continue
        values = dict(zip(fields, line.split(), strict=False))
        action = values.get("action", "")
        if action not in ("DROP", "ALLOW"):
            continue                       # INFO-EVENTS-LOST vb.
        try:
            local = datetime.fromisoformat(f"{values.get('date')} {values.get('time')}")
        except ValueError:
            continue
        blocked = action == "DROP"
        path = values.get("path", "")
        inbound = path == "RECEIVE"
        dport = values.get("dst-port", "-")
        pid = values.get("pid", "-")
        proto = values.get("protocol", "")
        out.append(EventRecord(
            time=local.astimezone(UTC),
            category=EventCategory.BLOCKED if blocked else EventCategory.ALLOWED,
            message=_direction_text(inbound, blocked),
            action="Engellendi" if blocked else "İzin verildi",
            source=_dash(values.get("src-ip", "")),
            destination=_dash(values.get("dst-ip", "")),
            port=int(dport) if dport.isdigit() else None,
            protocol=proto if proto.isalnum() else "",
            process=f"PID {pid}" if pid.isdigit() else "",
            rule="",
            detail="Windows Firewall günlüğü (pfirewall.log); Windows kural adını yazmaz.",
            fingerprint=fingerprint("pfw", line),
        ))
    return out


def _dash(v: str) -> str:
    return "" if v == "-" else v


def parse_journal_json(stdout: str) -> list[JournalEntry]:
    out = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        msg = obj.get("MESSAGE")
        if isinstance(msg, list):                     # UTF-8 olmayan mesaj: bayt dizisi
            msg = bytes(b for b in msg if isinstance(b, int) and 0 <= b < 256).decode(
                "utf-8", "replace")
        ts, cursor = obj.get("__REALTIME_TIMESTAMP"), obj.get("__CURSOR")
        if not isinstance(msg, str) or not isinstance(ts, str) or not ts.isdigit() \
                or not isinstance(cursor, str):
            continue
        out.append(JournalEntry(int(ts), msg, cursor))
    return out


# ---- Linux: journald -------------------------------------------------------------------


def validate_cursor(cursor: str | None) -> str | None:
    if cursor is None:
        return None
    if not isinstance(cursor, str) or not _CURSOR_RE.fullmatch(cursor):
        raise ValidationError("Geçersiz günlük konumu.")
    return cursor


def find_journalctl() -> str | None:
    for d in TRUSTED_BIN_DIRS:
        p = Path(d) / "journalctl"
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return None


def can_read_kernel_log(euid: int | None = None, groups: Iterable[str] | None = None) -> bool:
    """Kernel günlüğü yetki istemeden okunabilir mi? (root veya adm/systemd-journal/wheel)"""
    if euid is None:
        geteuid = getattr(os, "geteuid", None)          # yalnızca POSIX'te var
        euid = geteuid() if geteuid is not None else -1
    if euid == 0:
        return True
    if groups is None:
        try:
            import importlib

            grp: Any = importlib.import_module("grp")      # yalnızca POSIX'te var
            getgroups = getattr(os, "getgroups", None)
            groups = [grp.getgrgid(g).gr_name for g in (getgroups() if getgroups else [])]
        except (ImportError, KeyError, OSError):
            groups = []
    return bool(JOURNAL_GROUPS & set(groups))


def journal_argv(journalctl: str, cursor: str | None, since_s: int,
                 grep: bool = True) -> list[str]:
    argv = [journalctl, "-k", "-o", "json", "--no-pager", "-n", str(MAX_ENTRIES)]
    cursor = validate_cursor(cursor)
    if cursor:
        argv.append(f"--after-cursor={cursor}")
    else:
        argv.append(f"--since=@{int(since_s)}")
    if grep:
        argv.append(f"--grep={nft.LOG_PREFIX}")
    return argv


def read_journal(cursor: str | None, since_s: int, runner: Runner = subprocess.run,
                 journalctl: str | None = None) -> list[JournalEntry]:
    path = journalctl or find_journalctl()
    if path is None:
        raise PacketLogError("journalctl bulunamadı.")
    res = runner(journal_argv(path, cursor, since_s), capture_output=True, text=True,
                 timeout=JOURNAL_TIMEOUT_S, check=False)
    if res.returncode != 0 and "pattern" in (res.stderr or "").lower():
        # journalctl desen desteği olmadan derlenmiş: filtre Python'da yapılır.
        res = runner(journal_argv(path, cursor, since_s, grep=False), capture_output=True,
                     text=True, timeout=JOURNAL_TIMEOUT_S, check=False)
    if res.returncode not in (0, 1):            # 1: --grep eşleşme bulamadı
        raise PacketLogError((res.stderr or "").strip() or f"journalctl çıkış kodu "
                             f"{res.returncode}")
    return [e for e in parse_journal_json(res.stdout) if nft.LOG_PREFIX in e.message]


# ---- Windows: pfirewall.log --------------------------------------------------------------

WINDOWS_PROFILES = ("DomainProfile", "StandardProfile", "PublicProfile")
_FW_POLICY_KEY = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"


@dataclass(frozen=True, slots=True)
class WindowsLogSettings:
    dropped: bool
    allowed: bool
    files: tuple[str, ...]


def windows_log_settings() -> WindowsLogSettings:  # pragma: no cover - Windows
    """Profil günlük ayarları (kayıt defterinden, yetki istemez)."""
    import importlib

    winreg: Any = importlib.import_module("winreg")
    dropped = allowed = False
    files: list[str] = []
    for profile in WINDOWS_PROFILES:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                rf"{_FW_POLICY_KEY}\{profile}\Logging") as key:
                values: dict[str, Any] = {}
                for name in ("LogDroppedPackets", "LogSuccessfulConnections", "LogFilePath"):
                    try:
                        values[name] = winreg.QueryValueEx(key, name)[0]
                    except FileNotFoundError:
                        pass
        except FileNotFoundError:
            values = {}
        dropped |= bool(values.get("LogDroppedPackets"))
        allowed |= bool(values.get("LogSuccessfulConnections"))
        path = os.path.expandvars(str(values.get("LogFilePath") or
                                      r"%systemroot%\system32\LogFiles\Firewall\pfirewall.log"))
        if path not in files:
            files.append(path)
    return WindowsLogSettings(dropped, allowed, tuple(files))


def netsh_logging_argv(netsh: str, dropped: bool | None, allowed: bool | None) -> list[list[str]]:
    """Sabit argümanlı netsh komutları. Yalnızca günlük ayarını değiştirir."""
    cmds = []
    for flag, name in ((dropped, "droppedconnections"), (allowed, "allowedconnections")):
        if flag is not None:
            cmds.append([netsh, "advfirewall", "set", "allprofiles", "logging", name,
                         "enable" if flag else "disable"])
    return cmds


def tail_lines(path: Path, max_lines: int,
               opener: Callable[[Path], Any] | None = None) -> list[str]:
    """Dosyanın başlık (#) satırları ve son ``max_lines`` satırı. ``opener`` metin akışı
    döndürür; verilmezse normal ``open``."""
    if not 1 <= max_lines <= MAX_WINDOWS_LINES:
        raise ValidationError("Geçersiz satır sayısı.")
    try:
        fh = opener(path) if opener else path.open("r", encoding="utf-8", errors="replace")
        with fh:
            lines = fh.readlines()
    except FileNotFoundError:
        return []
    header = [ln for ln in lines[:8] if ln.startswith("#")]
    return header + lines[-max_lines:]


def open_backup_read(path: Path) -> Any:  # pragma: no cover - Windows
    """pfirewall.log'u yönetici olarak OKUMAK için açar.

    Windows bu dosyanın ACL'sini yalnızca firewall hizmetine (NT SERVICE\\MpsSvc) verebilir;
    yönetici bile normal ``open`` ile "Errno 13 Permission denied" alır. Yöneticinin sahip
    olduğu SeBackupPrivilege açılıp dosya FILE_FLAG_BACKUP_SEMANTICS ile salt-okunur açılır:
    ACL değiştirilmez, dosyaya yazılmaz. Hizmet dosyayı yazarken açık tuttuğu için paylaşım
    kipleri geniş tutulur."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel32: Any = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
    advapi32: Any = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
    _enable_privilege(kernel32, advapi32, "SeBackupPrivilege")

    generic_read = 0x80000000
    share_all = 0x1 | 0x2 | 0x4          # READ | WRITE | DELETE
    open_existing = 3
    backup_semantics = 0x02000000
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                     wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD,
                                     wintypes.HANDLE]
    handle = kernel32.CreateFileW(str(path), generic_read, share_all, None, open_existing,
                                  backup_semantics, None)
    if handle in (None, wintypes.HANDLE(-1).value):
        err = ctypes.get_last_error()  # type: ignore[attr-defined,unused-ignore]
        if err in (2, 3):                # dosya/klasör yok
            raise FileNotFoundError(str(path))
        raise PermissionError(err, f"{path} açılamadı (Windows hata kodu {err})")
    fd = msvcrt.open_osfhandle(handle, os.O_RDONLY)  # type: ignore[attr-defined,unused-ignore]
    return os.fdopen(fd, "r", encoding="utf-8", errors="replace")


def _enable_privilege(kernel32: Any, advapi32: Any, name: str) -> bool:  # pragma: no cover
    """Süreç belirtecinde bir ayrıcalığı açar (yalnızca bu süreç, kalıcı değil)."""
    import ctypes
    from ctypes import wintypes

    class LUID(ctypes.Structure):
        _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

    class LUID_AND_ATTRIBUTES(ctypes.Structure):  # noqa: N801
        _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]

    class TOKEN_PRIVILEGES(ctypes.Structure):  # noqa: N801
        _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 1)]

    token_adjust, token_query, se_enabled = 0x20, 0x8, 0x2
    token = wintypes.HANDLE()
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), token_adjust | token_query,
                                     ctypes.byref(token)):
        return False
    try:
        luid = LUID()
        if not advapi32.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
            return False
        tp = TOKEN_PRIVILEGES(1, (LUID_AND_ATTRIBUTES * 1)(LUID_AND_ATTRIBUTES(luid, se_enabled)))
        advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)
        err: int = ctypes.get_last_error()  # type: ignore[attr-defined,unused-ignore]
        return err == 0
    finally:
        kernel32.CloseHandle(token)


def netsh_path(system_dir: Callable[[], str] | None = None) -> str:
    """netsh.exe'nin tam yolu (PATH'e güvenilmez)."""
    if system_dir is None:  # pragma: no cover - Windows
        from batcave.backends.windows_task import powershell_path

        base = powershell_path().rsplit("\\WindowsPowerShell", 1)[0]
    else:
        base = system_dir()
    return f"{base}\\netsh.exe"
