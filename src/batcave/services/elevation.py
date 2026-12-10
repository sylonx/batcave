"""Kontrollu yetki yükseltme.

Uygulama yetkisiz acilir. Yetki gereken bir işlem istendiginde:

1. İşlem adı whitelist'te mi kontrol edilir (``batcave.helper.OPERATIONS``).
2. Linux'ta ``pkexec`` (polkit parolası), Windows'ta UAC istemi ile yalnızca
   ``batcave.helper`` sureci yukseltilir.
3. Komut her zaman argv listesi olarak kurulur; ``shell=True`` kullanilmaz.
"""

from __future__ import annotations

import json
import logging
import ntpath
import os
import shutil
import subprocess  # noqa: S404 - argv listesiyle, shell olmadan kullanilir
import sys
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from batcave.core.errors import PrivilegeError
from batcave.core.platform_info import OSFamily
from batcave.helper import OPERATIONS, PROTOCOL_VERSION
from batcave.i18n import current_language, tr

log = logging.getLogger(__name__)

HELPER_FROZEN_FLAG = "--batcave-helper"
# Debian paketi: polkit politikası yalnızca bu root'a ait sarmalayıcıya izin verir.
LINUX_HELPER_WRAPPER = Path("/usr/libexec/batcave/batcave-helper")
PKEXEC_DISMISSED = 126   # kullanici iptal etti / yetki verilmedi
PKEXEC_ERROR = 127
DEFAULT_TIMEOUT_S = 120


@dataclass(frozen=True, slots=True)
class ElevationResult:
    ok: bool
    result: dict[str, Any]
    error: str = ""
    kind: str = ""


def helper_base_command() -> list[str]:
    """Yardımcı sureci baslatan argv (yükseltme aracı haric).

    Paketlenmiş sürümde yardımcı süreç yalnızca yöneticinin yazabildiği bir konumdan
    yükseltilir; kullanıcının yazabildiği bir klasördeki exe yönetici olarak çalıştırılmaz
    (başka bir süreç dosyaları değiştirip yönetici yetkisi kazanabilirdi).
    """
    if getattr(sys, "frozen", False):  # PyInstaller paketi (Phase 10)
        if sys.platform.startswith("linux"):
            if not trusted_system_file(LINUX_HELPER_WRAPPER):
                raise PrivilegeError(
                    tr("Yetkili yardımcı süreç kurulu değil. Batcave'i .deb paketiyle kurun "
                       "({LINUX_HELPER_WRAPPER} root'a ait olmalı).",
                       LINUX_HELPER_WRAPPER=LINUX_HELPER_WRAPPER))
            return [str(LINUX_HELPER_WRAPPER)]
        if sys.platform == "win32" and not windows_protected_location(Path(sys.executable)):
            raise PrivilegeError(
                tr("Batcave yönetici işlemleri için 'Program Files' altına kurulmalıdır. "
                "Kurulum programını (Batcave-Setup.exe) kullanın."))
        return [sys.executable, HELPER_FROZEN_FLAG]
    # -I: yetkili süreç geçerli klasörü, PYTHON* ortam değişkenlerini ve kullanıcı
    # site-packages'ını sys.path'e almaz (root olarak yabancı kod yüklenmesini önler).
    return [sys.executable, "-I", "-m", "batcave.helper"]


def windows_protected_location(exe: Path, env: Mapping[str, str] | None = None) -> bool:
    """exe, standart kullanıcının yazamadığı Program Files klasörlerinden birinde mi."""
    env = os.environ if env is None else env
    roots = [env.get(k, "") for k in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")]
    target = ntpath.normcase(ntpath.normpath(str(exe)))
    for root in filter(None, roots):
        base = ntpath.normcase(ntpath.normpath(root)).rstrip("\\")
        if target.startswith(base + "\\"):
            return True
    return False


def trusted_system_file(path: Path) -> bool:
    """Dosya var, root'a ait ve başkası yazamıyor mu (yetkili çalıştırmaya uygun mu)."""
    try:
        st = path.stat()
    except OSError:
        return False
    return path.is_file() and st.st_uid == 0 and not st.st_mode & 0o022


def build_request(operation: str, params: dict[str, Any] | None = None) -> str:
    if operation not in OPERATIONS:
        raise PrivilegeError(tr("İzin verilmeyen yetkili işlem: {operation!r}",
                                operation=operation))
    return json.dumps({"version": PROTOCOL_VERSION, "operation": operation,
                       "params": params or {}, "lang": current_language()})


def request_digest(request: str) -> str:
    import hashlib

    return hashlib.sha256(request.encode("utf-8")).hexdigest()


def _parse_response(raw: str) -> ElevationResult:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PrivilegeError(tr("Yardımcı süreçten geçersiz yanıt: {msg}", msg=exc.msg)) from exc
    if not isinstance(data, dict):
        raise PrivilegeError(tr("Yardımcı süreçten beklenmeyen yanıt biçimi."))
    if data.get("ok"):
        return ElevationResult(True, dict(data.get("result") or {}))
    return ElevationResult(
        False, {}, str(data.get("error", tr("bilinmeyen hata"))), str(data.get("kind", ""))
    )


Runner = Callable[..., "subprocess.CompletedProcess[str]"]


class ElevationService:
    def __init__(
        self,
        family: OSFamily,
        runner: Runner = subprocess.run,
        which: Callable[[str], str | None] = shutil.which,
    ) -> None:
        self._family = family
        self._runner = runner
        self._which = which

    def is_supported(self) -> tuple[bool, str]:
        if self._family is OSFamily.LINUX:
            if self._which("pkexec") is None:
                return False, tr("pkexec bulunamadı (Debian: sudo apt install pkexec).")
            return True, tr("polkit (pkexec)")
        if self._family is OSFamily.WINDOWS:
            return True, tr("UAC (runas)")
        return False, tr("Desteklenmeyen platform.")

    def run(self, operation: str, params: dict[str, Any] | None = None) -> ElevationResult:
        request = build_request(operation, params)
        log.info("Yetkili işlem isteniyor: %s", operation)
        if self._family is OSFamily.LINUX:
            return self._run_linux(request)
        if self._family is OSFamily.WINDOWS:
            return self._run_windows(request)
        raise PrivilegeError(tr("Bu platformda yetki yükseltme desteklenmiyor."))

    # ---- Linux -----------------------------------------------------------------
    def _run_linux(self, request: str) -> ElevationResult:
        pkexec = self._which("pkexec")
        if pkexec is None:
            raise PrivilegeError(tr("pkexec bulunamadı; yetki yükseltme yapılamıyor."))
        argv = [pkexec, *helper_base_command()]
        try:
            proc = self._runner(
                argv,
                input=request,
                capture_output=True,
                text=True,
                timeout=DEFAULT_TIMEOUT_S,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise PrivilegeError(tr("Yetkili işlem zaman aşımına uğradı.")) from exc

        if proc.returncode == PKEXEC_DISMISSED:
            raise PrivilegeError(tr("Yetki isteği kullanıcı tarafından iptal edildi veya "
                                    "reddedildi."))
        if proc.returncode != 0:
            raise PrivilegeError(
                tr("Yardımcı süreç hata kodu {returncode}: {v0}", returncode=proc.returncode,
                   v0=proc.stderr.strip()[:500])
            )
        return _parse_response(proc.stdout)

    # ---- Windows ---------------------------------------------------------------
    def _run_windows(self, request: str) -> ElevationResult:
        with tempfile.TemporaryDirectory(prefix="batcave-") as tmp:
            req_file = Path(tmp) / "request.json"
            resp_file = Path(tmp) / "response.json"
            req_file.write_text(request, encoding="utf-8")
            # Yanıt dosyasını kullanıcı önceden oluşturur; yönetici yalnızca içeriğini yazar.
            # Yönetici dosyayı kendisi oluşturursa sahibi "Administrators" olur ve Python 3.12.4+
            # mkdtemp klasör ACL'si (yalnızca SYSTEM, Administrators, sahip) yüzünden yükseltilmemiş
            # uygulama yanıtı okuyamaz: "Errno 13 Permission denied".
            resp_file.write_bytes(b"")
            base = helper_base_command()
            # İstek dosyası kullanıcının klasöründe; yükseltilmiş süreç başlamadan önce başka
            # bir süreç değiştirebilir. Özet komut satırında taşınır (başlatıldıktan sonra
            # değiştirilemez) ve yardımcı süreç dosyayı özet tutmazsa reddeder.
            digest = request_digest(request)
            params = [*base[1:], "--request-file", str(req_file), "--request-sha256", digest,
                      "--response-file", str(resp_file)]
            exit_code = _shell_execute_runas(base[0], params)
            if exit_code != 0:
                raise PrivilegeError(tr("Yardımcı süreç hata kodu {exit_code}.",
                                        exit_code=exit_code))
            try:
                response = resp_file.read_text(encoding="utf-8")
            except OSError as exc:
                raise PrivilegeError(tr("Yardımcı sürecin yanıtı okunamadı: {exc}",
                                        exc=exc)) from exc
            if not response:
                raise PrivilegeError(tr("Yardımcı süreç yanıt üretmedi."))
            return _parse_response(response)


def _shell_execute_runas(executable: str, params: list[str]) -> int:  # pragma: no cover - Windows
    """UAC istemiyle sureci baslatir, bitmesini bekler ve cikis kodunu dondurur."""
    import ctypes
    from ctypes import wintypes

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("fMask", wintypes.ULONG),
            ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", wintypes.LPCWSTR),
            ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD),
            ("hIconOrMonitor", wintypes.HANDLE),
            ("hProcess", wintypes.HANDLE),
        ]

    see_mask_nocloseprocess = 0x00000040
    see_mask_noasync = 0x00000100
    sw_hide = 0
    infinite = 0xFFFFFFFF
    error_cancelled = 1223

    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = see_mask_nocloseprocess | see_mask_noasync
    info.lpVerb = "runas"
    info.lpFile = executable
    info.lpParameters = subprocess.list2cmdline(params)
    info.nShow = sw_hide

    shell32 = ctypes.windll.shell32  # type: ignore[attr-defined,unused-ignore]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined,unused-ignore]
    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        err = ctypes.GetLastError()  # type: ignore[attr-defined,unused-ignore]
        if err == error_cancelled:
            raise PrivilegeError(tr("Yetki isteği (UAC) kullanıcı tarafından iptal edildi."))
        raise PrivilegeError(tr("UAC ile başlatma başarısız (hata {err}).", err=err))
    try:
        kernel32.WaitForSingleObject(info.hProcess, infinite)
        code = wintypes.DWORD()
        kernel32.GetExitCodeProcess(info.hProcess, ctypes.byref(code))
        return int(code.value)
    finally:
        kernel32.CloseHandle(info.hProcess)
