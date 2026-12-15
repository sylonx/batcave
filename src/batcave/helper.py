"""Yetkili yardımcı süreç (privileged helper).

GUI asla root/yönetici olarak calismaz. Yetki gereken her işlem bu kucuk
surece, sabit bir işlem adı ve JSON parametrelerle devredilir:

* Yalnızca ``OPERATIONS`` icindeki işlemler çalıştırılabilir (whitelist).
* Her parametre burada YENIDEN dogrulanir; GUI'ye guvenilmez.
* İşlemler yalnızca Batcave'in kendi kurallarını değiştirebilir
  (Linux: ``inet batcave`` tablosu, Windows: "Batcave" grubu).
* Shell kullanilmaz; kullanıcı girdisi komut satirina birlestirilmez.
* Linux: ``pkexec`` ile baslatilir, istek stdin'den okunur, yanıt stdout'a yazilir.
* Windows: UAC ("runas") ile baslatilir; istek/yanıt kullaniciya özel gecici
  klasordeki JSON dosyalariyla tasinir.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from batcave.core.errors import BatcaveError, UnsupportedPlatformError, ValidationError
from batcave.core.platform_info import OSFamily, detect_platform
from batcave.core.privileges import current_privilege
from batcave.core.validation import new_rule_id, validate_rule_id
from batcave.i18n import LANGUAGES, set_language, tr
from batcave.models.firewall import FirewallRule, status_to_dict

PROTOCOL_VERSION = 1
MAX_REQUEST_BYTES = 512 * 1024
_BACKUP_DIR: Path | None = None

Operation = Callable[[dict[str, Any]], dict[str, Any]]


def _expect_keys(params: dict[str, Any], *keys: str) -> None:
    extra = set(params) - set(keys)
    missing = set(keys) - set(params)
    if extra or missing:
        raise ValidationError(tr("Beklenen parametreler: {v0}", v0=sorted(keys)))


def _rule_param(params: dict[str, Any]) -> FirewallRule:
    raw = params.get("rule")
    if not isinstance(raw, dict):
        raise ValidationError(tr("'rule' nesne olmalı"))
    return FirewallRule.from_dict(raw)


def _boot_hook_param(params: dict[str, Any]) -> bool:
    value = params.get("boot_hook", False)
    if not isinstance(value, bool):
        raise ValidationError(tr("'boot_hook' bool olmalı"))
    return value


def _optional_keys(params: dict[str, Any], required: tuple[str, ...],
                   optional: tuple[str, ...]) -> None:
    present = tuple(k for k in optional if k in params)
    _expect_keys(params, *required, *present)


def _add_params(params: dict[str, Any]) -> tuple[FirewallRule, str, bool]:
    """Ekleme: kimlik verilmezse yeni üretilir. Verilirse (devre dışı bırakılmış bir kuralı
    aynı kimlikle geri eklemek için) biçimi doğrulanır; çakışmayı backend reddeder.
    ``boot_hook``: açılış servisini/görevini de kur (kullanıcı onayladıysa)."""
    _optional_keys(params, ("rule",), ("id", "boot_hook"))
    rule_id = _id_param(params) if "id" in params else new_rule_id()
    return _rule_param(params), rule_id, _boot_hook_param(params)


def _id_param(params: dict[str, Any]) -> str:
    rid = params.get("id")
    if not isinstance(rid, str):
        raise ValidationError(tr("'id' metin olmalı"))
    return validate_rule_id(rid)


def _require(family: OSFamily) -> None:
    if detect_platform().family is not family:
        raise UnsupportedPlatformError(tr("Bu işlem yalnızca {value} üzerinde çalışır.",
                                          value=family.value))


def _op_ping(params: dict[str, Any]) -> dict[str, Any]:
    _expect_keys(params)
    info = detect_platform()
    return {
        "privilege": current_privilege(info.family).value,
        "platform": info.family.value,
        "pid": os.getpid(),
    }


def _nft() -> Any:
    from batcave.backends.linux import find_nft
    from batcave.backends.nft import NftRunner

    _require(OSFamily.LINUX)
    path = find_nft()
    if path is None:
        raise UnsupportedPlatformError(tr("nft bulunamadı (sudo apt install nftables)"))
    return NftRunner(path)


def _linux_backup(runner: Any, op: str) -> dict[str, Any]:
    """Değişiklikten ÖNCE tam yedek; alınamazsa işlem durur (BackupError)."""
    from batcave.backends import system_backup as sb

    path = sb.backup_linux(runner, op) if _BACKUP_DIR is None else \
        sb.backup_linux(runner, op, _BACKUP_DIR)
    return {"backup": str(path)}


def _op_linux_snapshot(params: dict[str, Any]) -> dict[str, Any]:
    from batcave.backends import nft

    _expect_keys(params)
    runner = _nft()
    status, rules = nft.parse_ruleset(runner.list_ruleset())
    status.details["version"] = runner.version()
    return {"status": status_to_dict(status), "rules": [r.to_dict() for r in rules]}


def _linux_after_write(runner: Any, boot_hook: bool = False) -> dict[str, Any]:
    """Yazmadan sonra kalıcı kural dosyasını güncelle; istenmişse açılış servisini kur."""
    from batcave.backends import linux_boot

    try:
        items = runner.list_ruleset()
        if boot_hook and not linux_boot.is_installed():
            linux_boot.install(items, runner.nft_path)
            return {"boot_hook": "installed"}
        return {"boot_hook": "synced" if linux_boot.sync(items) else "absent"}
    except (BatcaveError, OSError) as exc:
        return {"boot_hook": "failed", "boot_hook_error": str(exc)}


def _op_linux_add(params: dict[str, Any]) -> dict[str, Any]:
    from batcave.backends import nft

    rule, rule_id, boot_hook = _add_params(params)
    runner = _nft()
    backup = _linux_backup(runner, "add_rule")
    rid = nft.add_rule(runner, rule, rule_id)
    return {"id": rid, **backup, **_linux_after_write(runner, boot_hook)}


def _op_linux_update(params: dict[str, Any]) -> dict[str, Any]:
    from batcave.backends import nft

    _optional_keys(params, ("id", "rule"), ("boot_hook",))
    rule_id, rule, boot_hook = _id_param(params), _rule_param(params), _boot_hook_param(params)
    runner = _nft()
    backup = _linux_backup(runner, "update_rule")
    nft.update_rule(runner, rule_id, rule)
    return {**backup, **_linux_after_write(runner, boot_hook)}


def _op_linux_remove(params: dict[str, Any]) -> dict[str, Any]:
    from batcave.backends import nft

    _expect_keys(params, "id")
    rule_id = _id_param(params)
    runner = _nft()
    backup = _linux_backup(runner, "remove_rule")
    nft.remove_rule(runner, rule_id)
    return {**backup, **_linux_after_write(runner)}


def _op_linux_remove_all(params: dict[str, Any]) -> dict[str, Any]:
    from batcave.backends import nft

    _expect_keys(params)
    runner = _nft()
    backup = _linux_backup(runner, "remove_all")
    removed = nft.remove_own_table(runner)
    return {"removed": removed, **backup, **_linux_after_write(runner)}


def _replace_params(params: dict[str, Any]) -> tuple[list[FirewallRule], bool]:
    """Geri yükleme listesi: her kural kendi kimliğiyle (geri yüklenen kural aynı kimliği alır)."""
    _optional_keys(params, ("rules",), ("boot_hook",))
    raw = params["rules"]
    if not isinstance(raw, list):
        raise ValidationError(tr("'rules' liste olmalı"))
    rules: list[FirewallRule] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValidationError(tr("Kural bir nesne olmalı"))
        rule = _rule_param({"rule": item})
        rule.id = validate_rule_id(str(item.get("id") or ""))
        rules.append(rule)
    return rules, _boot_hook_param(params)


def _op_linux_replace_managed(params: dict[str, Any]) -> dict[str, Any]:
    from batcave.backends import nft

    rules, boot_hook = _replace_params(params)
    runner = _nft()
    backup = _linux_backup(runner, "restore")
    count = nft.replace_own_rules(runner, rules)
    return {"count": count, **backup, **_linux_after_write(runner, boot_hook)}


def _op_linux_read_packet_log(params: dict[str, Any]) -> dict[str, Any]:
    """Kernel günlüğündeki Batcave kayıtları (yalnızca okuma, sabit journalctl argümanları)."""
    from batcave.backends import packet_log as pl

    _require(OSFamily.LINUX)
    _expect_keys(params, "cursor", "since")
    cursor, since = params["cursor"], params["since"]
    if cursor is not None and not isinstance(cursor, str):
        raise ValidationError(tr("'cursor' metin olmalı"))
    if not isinstance(since, int) or isinstance(since, bool) or since < 0:
        raise ValidationError(tr("'since' pozitif tamsayı olmalı"))
    entries = pl.read_journal(pl.validate_cursor(cursor), since)
    return {"entries": [{"ts_us": e.ts_us, "message": e.message, "cursor": e.cursor}
                        for e in entries]}


def _op_linux_uninstall_boot_hook(params: dict[str, Any]) -> dict[str, Any]:
    from batcave.backends import linux_boot

    _expect_keys(params)
    _require(OSFamily.LINUX)
    return {"removed": linux_boot.uninstall()}


def _windows_boot_hook() -> dict[str, Any]:
    from batcave.backends import windows_task as t

    try:
        t.install(t.scheduler_session(), t.powershell_path())
    except Exception as exc:  # noqa: BLE001
        return {"boot_hook": "failed", "boot_hook_error": str(exc)}
    return {"boot_hook": "installed"}


def _windows_backup(op: str) -> dict[str, Any]:  # pragma: no cover
    """Değişiklikten ÖNCE ``netsh advfirewall export`` ile tam yedek; alınamazsa işlem durur."""
    from batcave.backends import packet_log as pl
    from batcave.backends import system_backup as sb

    return {"backup": str(sb.backup_windows(pl.netsh_path(), op, _BACKUP_DIR))}


def _op_windows_add(params: dict[str, Any]) -> dict[str, Any]:
    from batcave.backends import windows_com as w

    _require(OSFamily.WINDOWS)
    rule, rule_id, boot_hook = _add_params(params)
    backup = _windows_backup("add_rule")
    with w.com_session() as (policy, factory):
        rid = w.add_rule(policy, factory, rule, rule_id)
        extra = _windows_boot_hook() if boot_hook else {}
    return {"id": rid, **backup, **extra}


def _op_windows_update(params: dict[str, Any]) -> dict[str, Any]:
    from batcave.backends import windows_com as w

    _require(OSFamily.WINDOWS)
    _optional_keys(params, ("id", "rule"), ("boot_hook",))
    boot_hook = _boot_hook_param(params)
    rule_id, rule = _id_param(params), _rule_param(params)
    backup = _windows_backup("update_rule")
    with w.com_session() as (policy, _):
        w.update_rule(policy, rule_id, rule)
        return {**backup, **(_windows_boot_hook() if boot_hook else {})}


def _op_windows_uninstall_boot_hook(params: dict[str, Any]) -> dict[str, Any]:
    from batcave.backends import windows_com as w
    from batcave.backends import windows_task as t

    _require(OSFamily.WINDOWS)
    _expect_keys(params)
    with w.com_session():
        return {"removed": t.uninstall(t.scheduler_session())}


def _op_windows_remove(params: dict[str, Any]) -> dict[str, Any]:
    from batcave.backends import windows_com as w

    _require(OSFamily.WINDOWS)
    _expect_keys(params, "id")
    rule_id = _id_param(params)
    backup = _windows_backup("remove_rule")
    with w.com_session() as (policy, _):
        w.remove_rule(policy, rule_id)
    return backup


MAX_BATCH = 16


def _batch_params(params: dict[str, Any]) -> tuple[list[tuple[FirewallRule, str]], list[str]]:
    _expect_keys(params, "add", "remove")
    raw_add, raw_remove = params["add"], params["remove"]
    if not isinstance(raw_add, list) or not isinstance(raw_remove, list):
        raise ValidationError(tr("'add' ve 'remove' liste olmalı"))
    if len(raw_add) + len(raw_remove) > MAX_BATCH or not (raw_add or raw_remove):
        raise ValidationError(tr("Toplu işlem 1-{MAX_BATCH} değişiklik içermeli",
                                 MAX_BATCH=MAX_BATCH))
    add = [(_rule_param({"rule": r}), new_rule_id()) for r in raw_add]
    remove = [_id_param({"id": rid}) for rid in raw_remove]
    if len(set(remove)) != len(remove):
        raise ValidationError(tr("Aynı kural iki kez silinemez"))
    return add, remove


def _op_windows_apply_batch(params: dict[str, Any]) -> dict[str, Any]:
    from batcave.backends import windows_com as w

    _require(OSFamily.WINDOWS)
    add, remove = _batch_params(params)
    backup = _windows_backup("apply_batch")
    with w.com_session() as (policy, factory):
        return {"ids": w.apply_batch(policy, factory, add, remove), **backup}


def _op_windows_read_firewall_log(params: dict[str, Any]) -> dict[str, Any]:  # pragma: no cover
    from batcave.backends import packet_log as pl

    _require(OSFamily.WINDOWS)
    _expect_keys(params, "max_lines")
    n = params["max_lines"]
    if not isinstance(n, int) or isinstance(n, bool):
        raise ValidationError(tr("'max_lines' tamsayı olmalı"))
    settings = pl.windows_log_settings()
    lines: list[str] = []
    for f in settings.files:
        lines += pl.tail_lines(Path(f), n)
    return {"lines": lines, "files": list(settings.files)}


def _logging_flag(params: dict[str, Any], key: str) -> bool | None:
    v = params[key]
    if v is not None and not isinstance(v, bool):
        raise ValidationError(tr("'{key}' bool veya null olmalı", key=key))
    return v


def _op_windows_set_firewall_logging(params: dict[str, Any]) -> dict[str, Any]:
    """Windows Firewall profil günlüğünü açar/kapatır (kullanıcı onayıyla çağrılır).
    Firewall'u veya kuralları değiştirmez."""
    import subprocess  # noqa: S404

    from batcave.backends import packet_log as pl

    _require(OSFamily.WINDOWS)
    _expect_keys(params, "dropped", "allowed")
    dropped, allowed = _logging_flag(params, "dropped"), _logging_flag(params, "allowed")
    if dropped is None and allowed is None:
        raise ValidationError(tr("Değiştirilecek ayar yok"))
    backup = _windows_backup("set_logging")  # pragma: no cover
    for argv in pl.netsh_logging_argv(pl.netsh_path(), dropped, allowed):  # pragma: no cover
        res = subprocess.run(argv, capture_output=True, text=True, timeout=30,  # noqa: S603
                             check=False)
        if res.returncode != 0:
            raise pl.PacketLogError((res.stdout or res.stderr or tr("netsh hatası")).strip())
    return backup  # pragma: no cover


def _op_windows_remove_all(params: dict[str, Any]) -> dict[str, Any]:
    from batcave.backends import windows_com as w

    _require(OSFamily.WINDOWS)
    _expect_keys(params)
    backup = _windows_backup("remove_all")
    with w.com_session() as (policy, _):
        return {"removed": w.remove_all_managed(policy), **backup}


def _op_windows_replace_managed(params: dict[str, Any]) -> dict[str, Any]:
    from batcave.backends import windows_com as w

    _require(OSFamily.WINDOWS)
    rules, boot_hook = _replace_params(params)
    backup = _windows_backup("restore")
    with w.com_session() as (policy, factory):
        count = w.replace_managed(policy, factory, rules)
        extra = _windows_boot_hook() if boot_hook else {}
    return {"count": count, **backup, **extra}


def _op_linux_install_log_export(params: dict[str, Any]) -> dict[str, Any]:
    """Yalnızca Batcave önekli kernel günlüğü satırlarını okunur dosyaya aktaran servis.
    Firewall yapılandırmasını değiştirmez."""
    from batcave.backends import log_export

    _expect_keys(params)
    _require(OSFamily.LINUX)
    log_export.linux_install()
    return {"installed": True, "file": str(log_export.LINUX_LOG_FILE)}


def _op_linux_uninstall_log_export(params: dict[str, Any]) -> dict[str, Any]:
    from batcave.backends import log_export

    _expect_keys(params)
    _require(OSFamily.LINUX)
    return {"removed": log_export.linux_uninstall()}


def _windows_system_tool(name: str) -> str:  # pragma: no cover
    from batcave.backends import packet_log as pl

    return pl.netsh_path().rsplit("\\", 1)[0] + "\\" + name


def _windows_install_log_export() -> dict[str, Any]:  # pragma: no cover
    from batcave.backends import log_export

    backup = _windows_backup("install_log_export")
    directory = log_export.windows_log_dir()
    directory.mkdir(parents=True, exist_ok=True)
    log_export.run_checked([log_export.icacls_argv(_windows_system_tool("icacls.exe"),
                                                   directory)])
    log_file = str(log_export.windows_log_file())
    log_export.run_checked(log_export.netsh_log_argv(_windows_system_tool("netsh.exe"),
                                                     log_file))
    _windows_log_access(install=True, log_file=log_file)
    return {"installed": True, "file": log_file, **backup}


def _windows_log_access(install: bool, log_file: str = "") -> None:  # pragma: no cover
    import subprocess

    from batcave.backends import windows_task as wt

    scheduler = wt.scheduler_session()
    if not install:
        wt.uninstall_log_access(scheduler)
        return
    icacls = _windows_system_tool("icacls.exe")
    wt.install_log_access(scheduler, icacls, log_file)
    subprocess.run([icacls, log_file, "/grant", wt.USERS_READ, "/Q"],  # noqa: S603
                   capture_output=True, text=True, timeout=30, check=False,
                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def _windows_uninstall_log_export() -> dict[str, Any]:  # pragma: no cover
    from batcave.backends import log_export

    backup = _windows_backup("uninstall_log_export")
    log_export.run_checked(log_export.windows_restore_argv(_windows_system_tool("netsh.exe")))
    _windows_log_access(install=False)
    return {"removed": True, **backup}


def _op_windows_install_log_export(params: dict[str, Any]) -> dict[str, Any]:
    """Profil günlüğünü kullanıcıların okuyabildiği Batcave klasörüne alır ve engellenen
    bağlantı kaydını açar. Kurallar, profiller ve firewall durumu değişmez."""
    _expect_keys(params)
    _require(OSFamily.WINDOWS)
    return _windows_install_log_export()


def _op_windows_uninstall_log_export(params: dict[str, Any]) -> dict[str, Any]:
    """Günlük yolunu Windows varsayılanına döndürür (kayıt açık/kapalı durumu değişmez)."""
    _expect_keys(params)
    _require(OSFamily.WINDOWS)
    return _windows_uninstall_log_export()


def _op_set_autostart_all_users(family: OSFamily) -> Operation:
    """Herkes için başlatma kaydını yazar/siler. Başlatılacak komutu GUI değil bu
    süreç belirler (``launch_command``); yalnızca Batcave'in kendi kaydına dokunur."""

    def op(params: dict[str, Any]) -> dict[str, Any]:
        from batcave.services import autostart

        _require(family)
        _expect_keys(params, "enabled")
        enabled = params["enabled"]
        if not isinstance(enabled, bool):
            raise ValidationError(tr("'enabled' bool olmalı"))
        target = autostart.system_autostart(family is OSFamily.WINDOWS)
        target.set_enabled(enabled)
        return {"enabled": target.is_enabled(), "location": target.location}

    return op


OPERATIONS: dict[str, Operation] = {
    "ping": _op_ping,
    "linux.snapshot": _op_linux_snapshot,
    "linux.add_rule": _op_linux_add,
    "linux.update_rule": _op_linux_update,
    "linux.remove_rule": _op_linux_remove,
    "linux.remove_all": _op_linux_remove_all,
    "linux.replace_managed": _op_linux_replace_managed,
    "linux.uninstall_boot_hook": _op_linux_uninstall_boot_hook,
    "linux.read_packet_log": _op_linux_read_packet_log,
    "windows.add_rule": _op_windows_add,
    "windows.update_rule": _op_windows_update,
    "windows.remove_rule": _op_windows_remove,
    "windows.remove_all": _op_windows_remove_all,
    "windows.replace_managed": _op_windows_replace_managed,
    "windows.apply_batch": _op_windows_apply_batch,
    "windows.read_firewall_log": _op_windows_read_firewall_log,
    "windows.set_firewall_logging": _op_windows_set_firewall_logging,
    "windows.uninstall_boot_hook": _op_windows_uninstall_boot_hook,
    "linux.install_log_export": _op_linux_install_log_export,
    "linux.uninstall_log_export": _op_linux_uninstall_log_export,
    "windows.install_log_export": _op_windows_install_log_export,
    "windows.uninstall_log_export": _op_windows_uninstall_log_export,
    "linux.set_autostart_all_users": _op_set_autostart_all_users(OSFamily.LINUX),
    "windows.set_autostart_all_users": _op_set_autostart_all_users(OSFamily.WINDOWS),
}


def dispatch(op_name: str, params: dict[str, Any]) -> dict[str, Any]:
    """İslemi çalıştırır ve protokol yanitini dondurur. Hatalar yanita yazilir."""
    if op_name not in OPERATIONS:
        return {
            "ok": False, "kind": "PrivilegeError", "error": tr("izin verilmeyen işlem: {op_name!r}",
                                                               op_name=op_name)
        }
    try:
        result = OPERATIONS[op_name](params)
    except BatcaveError as exc:
        return {"ok": False, "kind": type(exc).__name__, "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "kind": "BatcaveError", "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, "result": result}


def handle_request(raw: str) -> dict[str, Any]:
    """Ham JSON isteğini dogrular ve çalıştırır. Her zaman bir yanıt sozlugu dondurur."""
    if len(raw.encode("utf-8")) > MAX_REQUEST_BYTES:
        return {"ok": False, "error": tr("istek çok büyük")}
    try:
        req = json.loads(raw)
    except json.JSONDecodeError as exc:
        return {"ok": False, "error": tr("geçersiz JSON: {msg}", msg=exc.msg)}
    if not isinstance(req, dict):
        return {"ok": False, "error": tr("istek bir nesne olmalı")}
    if req.get("version") != PROTOCOL_VERSION:
        return {"ok": False, "error": tr("desteklenmeyen protokol sürümü")}
    if "lang" in req:
        if req["lang"] not in LANGUAGES:
            return {"ok": False, "error": tr("desteklenmeyen dil")}
        set_language(req["lang"])
    op_name = req.get("operation")
    params = req.get("params", {})
    if not isinstance(op_name, str):
        return {"ok": False, "error": tr("işlem adı metin olmalı")}
    if not isinstance(params, dict):
        return {"ok": False, "error": tr("params bir nesne olmalı")}
    return dispatch(op_name, params)


def _handle_file_request(path: Path, expected_sha256: str | None) -> dict[str, Any]:
    """Windows (UAC): istek dosyası, komut satırındaki SHA-256 özetiyle eşleşmeli.

    Dosya kullanıcının geçici klasöründedir; yükseltme sırasında değiştirilmişse
    (aynı kullanıcıdaki başka bir süreç tarafından) istek reddedilir."""
    import hashlib
    import hmac

    if not expected_sha256:
        return {"ok": False, "error": tr("istek özeti (--request-sha256) eksik")}
    try:
        if path.stat().st_size > MAX_REQUEST_BYTES:
            return {"ok": False, "error": tr("istek çok büyük")}
        data = path.read_bytes()
    except OSError as exc:
        return {"ok": False, "error": tr("istek dosyası okunamadı: {exc}", exc=exc)}
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, expected_sha256.lower()):
        return {"ok": False, "kind": "PrivilegeError",
                "error": tr("istek dosyası değiştirilmiş; işlem reddedildi")}
    return handle_request(data.decode("utf-8", errors="replace"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="batcave-helper")
    parser.add_argument("--request-file", type=Path)
    parser.add_argument("--request-sha256")
    parser.add_argument("--response-file", type=Path)
    args = parser.parse_args(argv)

    if args.request_file is not None:
        response = json.dumps(_handle_file_request(args.request_file, args.request_sha256))
    else:
        response = json.dumps(handle_request(sys.stdin.read(MAX_REQUEST_BYTES + 1)))

    if args.response_file is not None:
        args.response_file.write_text(response, encoding="utf-8")
    else:
        sys.stdout.write(response)
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
