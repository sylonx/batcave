"""Windows: geçici Batcave kurallarını açılışta silen zamanlanmış görev (ürün Phase 3).

Windows Firewall kuralları kalıcıdır; "yeniden başlatmaya kadar" geçerli kural için
açılışta bir temizlik gerekir:

* Görev ``\\Batcave\\RemoveTemporaryRules``: tetikleyici = sistem açılışı, hesap = SYSTEM.
* Eylem yalnızca sistem dizinindeki ``powershell.exe`` ile SABİT bir komuttur:
  grubu "Batcave" olan VE adı ``[bcv:<id>:t]`` ile biten kuralları siler. Kullanıcı girdisi
  ya da kullanıcının yazabildiği bir dosya SYSTEM olarak çalıştırılmaz.
* PowerShell yolu ortam değişkeninden değil ``GetSystemDirectoryW``'den alınır.
* Görev yalnızca kullanıcı onayıyla kurulur ve kaldırılabilir.

COM nesneleri parametre olarak verilir; testlerde sahte nesnelerle çalışır.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from typing import Any

from batcave.core.errors import BatcaveError
from batcave.i18n import tr
from batcave.models.firewall import BATCAVE_RULE_TAG

TASK_FOLDER = "\\Batcave"
TASK_NAME = "RemoveTemporaryRules"
LOG_TASK_NAME = "AllowFirewallLogRead"
TASK_TRIGGER_TIME = 1
TASK_INSTANCES_IGNORE_NEW = 2
LOG_TASK_INTERVAL = "PT1M"
USERS_READ = "*S-1-5-32-545:R"
TASK_TRIGGER_BOOT = 8
TASK_ACTION_EXEC = 0
TASK_CREATE_OR_UPDATE = 6
TASK_LOGON_SERVICE_ACCOUNT = 5
TASK_RUNLEVEL_HIGHEST = 1
HRESULT_NOT_FOUND = (-2147024894, -2147024893)

CLEANUP_SCRIPT = (
    "$ErrorActionPreference = 'Stop'; "
    f"Get-NetFirewallRule -Group '{BATCAVE_RULE_TAG}' -ErrorAction SilentlyContinue | "
    "Where-Object { $_.DisplayName -cmatch '\\[bcv:[0-9a-f]{12}:t\\]$' } | "
    "Remove-NetFirewallRule"
)

Scheduler = Any


class TaskSchedulerError(BatcaveError):
    """Zamanlanmış görev kurulamadı/kaldırılamadı."""


def encoded_command(script: str = CLEANUP_SCRIPT) -> str:
    """PowerShell -EncodedCommand: tırnak/kaçış sorunu olmadan sabit betik."""
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def powershell_path(system_dir: Callable[[], str] | None = None) -> str:
    if system_dir is None:  # pragma: no cover
        import ctypes

        buf = ctypes.create_unicode_buffer(260)
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined,unused-ignore]
        if not kernel32.GetSystemDirectoryW(buf, 260):
            raise TaskSchedulerError(tr("Sistem dizini okunamadı."))
        base = buf.value
    else:
        base = system_dir()
    return f"{base}\\WindowsPowerShell\\v1.0\\powershell.exe"


def _hresults(exc: Exception) -> list[int]:
    """COM hatasındaki HRESULT'lar. pywin32 geç bağlı çağrılarda dış kodu
    DISP_E_EXCEPTION (-2147352567) yapar; asıl kod ``excepinfo[5]`` (scode) içindedir."""
    args = exc.args
    codes = [args[0]] if args and isinstance(args[0], int) else []
    if len(args) > 2 and isinstance(args[2], tuple) and len(args[2]) > 5 \
            and isinstance(args[2][5], int):
        codes.append(args[2][5])
    return codes


def _not_found(exc: Exception) -> bool:
    return any(code in HRESULT_NOT_FOUND for code in _hresults(exc))


def _folder(scheduler: Scheduler, create: bool) -> Any | None:
    """Batcave klasörü; yoksa (create=False) None. Erişim hatası yukarı iletilir."""
    root = scheduler.GetFolder("\\")
    try:
        return scheduler.GetFolder(TASK_FOLDER)
    except Exception as exc:
        if not _not_found(exc):
            raise
        return root.CreateFolder(TASK_FOLDER) if create else None


def install(scheduler: Scheduler, powershell: str) -> None:
    folder = _folder(scheduler, create=True)
    assert folder is not None
    td = scheduler.NewTask(0)
    td.RegistrationInfo.Author = "Batcave"
    td.RegistrationInfo.Description = tr(
        "Batcave: yeniden başlatmaya kadar geçerli (geçici) firewall kurallarını açılışta "
        "siler. Yalnızca 'Batcave' grubundaki [bcv:...:t] etiketli kurallara dokunur."
    )
    td.Settings.Enabled = True
    td.Settings.StartWhenAvailable = True
    td.Settings.DisallowStartIfOnBatteries = False
    td.Settings.StopIfGoingOnBatteries = False
    td.Settings.ExecutionTimeLimit = "PT5M"
    td.Principal.RunLevel = TASK_RUNLEVEL_HIGHEST
    td.Triggers.Create(TASK_TRIGGER_BOOT)
    action = td.Actions.Create(TASK_ACTION_EXEC)
    action.Path = powershell
    action.Arguments = ("-NoProfile -NonInteractive -ExecutionPolicy Bypass "
                        f"-EncodedCommand {encoded_command()}")
    try:
        folder.RegisterTaskDefinition(TASK_NAME, td, TASK_CREATE_OR_UPDATE, "SYSTEM", None,
                                      TASK_LOGON_SERVICE_ACCOUNT)
    except Exception as exc:
        raise TaskSchedulerError(tr("Zamanlanmış görev kaydedilemedi: {exc}", exc=exc)) from exc


def log_access_arguments(target: str) -> str:
    """icacls argümanları: yalnızca Kullanıcılar grubuna okuma izni verir."""
    if '"' in target or not target:
        raise TaskSchedulerError(tr("Geçersiz günlük yolu: {path}", path=target))
    return f'"{target}" /grant {USERS_READ} /Q'


def install_log_access(scheduler: Scheduler, icacls: str, log_file: str,
                       start: str = "2026-01-01T00:00:00") -> None:
    """Güvenlik duvarı servisi günlük dosyasının izinlerini her dönüşte sıfırlar;
    bu görev SYSTEM olarak açılışta ve dakikada bir Kullanıcılar'a okuma izni verir."""
    folder = _folder(scheduler, create=True)
    assert folder is not None
    td = scheduler.NewTask(0)
    td.RegistrationInfo.Author = "Batcave"
    td.RegistrationInfo.Description = tr(
        "Batcave: Windows Firewall günlüğünü (yalnızca Batcave klasöründeki pfirewall.log) "
        "standart kullanıcıların okuyabilmesi için okuma izni verir. Kuralları ve firewall "
        "ayarlarını değiştirmez."
    )
    td.Settings.Enabled = True
    td.Settings.Hidden = True
    td.Settings.StartWhenAvailable = True
    td.Settings.DisallowStartIfOnBatteries = False
    td.Settings.StopIfGoingOnBatteries = False
    td.Settings.ExecutionTimeLimit = "PT1M"
    td.Settings.MultipleInstances = TASK_INSTANCES_IGNORE_NEW
    td.Principal.RunLevel = TASK_RUNLEVEL_HIGHEST
    td.Triggers.Create(TASK_TRIGGER_BOOT)
    timed = td.Triggers.Create(TASK_TRIGGER_TIME)
    timed.StartBoundary = start
    timed.Repetition.Interval = LOG_TASK_INTERVAL
    timed.Repetition.Duration = ""
    for target in (log_file, log_file + ".old"):
        action = td.Actions.Create(TASK_ACTION_EXEC)
        action.Path = icacls
        action.Arguments = log_access_arguments(target)
    try:
        folder.RegisterTaskDefinition(LOG_TASK_NAME, td, TASK_CREATE_OR_UPDATE, "SYSTEM",
                                      None, TASK_LOGON_SERVICE_ACCOUNT)
    except Exception as exc:
        raise TaskSchedulerError(tr("Zamanlanmış görev kaydedilemedi: {exc}", exc=exc)) from exc


def uninstall_log_access(scheduler: Scheduler) -> bool:
    folder = _folder(scheduler, create=False)
    if folder is None:
        return False
    try:
        folder.DeleteTask(LOG_TASK_NAME, 0)
    except Exception as exc:
        if _not_found(exc):
            return False
        raise TaskSchedulerError(tr("Zamanlanmış görev kaldırılamadı: {exc}", exc=exc)) from exc
    return True


def is_installed(scheduler: Scheduler) -> bool | None:
    """Görev var mı? Yetkisiz kullanıcı okuyamıyorsa ``None`` (bilinmiyor)."""
    try:
        folder = _folder(scheduler, create=False)
        if folder is None:
            return False
        folder.GetTask(TASK_NAME)
        return True
    except Exception as exc:  # noqa: BLE001
        return False if _not_found(exc) else None


def uninstall(scheduler: Scheduler) -> bool:
    folder = _folder(scheduler, create=False)
    if folder is None:
        return False
    try:
        folder.DeleteTask(TASK_NAME, 0)
    except Exception as exc:
        if _not_found(exc):
            return False
        raise TaskSchedulerError(tr("Zamanlanmış görev kaldırılamadı: {exc}", exc=exc)) from exc
    return True


def scheduler_session() -> Any:  # pragma: no cover
    """Bağlı ``Schedule.Service`` nesnesi (çağıran CoInitialize etmiş olmalı)."""
    try:
        import win32com.client
    except ImportError as exc:
        raise TaskSchedulerError(tr("pywin32 kurulu değil (pip install pywin32).")) from exc
    svc = win32com.client.Dispatch("Schedule.Service")
    svc.Connect()
    return svc
