"""Firewall yapılandırmasının otomatik yedeği (yalnızca yetkili yardımcı süreçte çalışır).

Batcave firewall'a her yazmadan ÖNCE tüm yapılandırmanın tam bir kopyasını alır:

* Linux: ``nft list ruleset`` çıktısı ``/var/lib/batcave/backups/*.nft``.
  Dosyanın başında ``flush ruleset`` vardır; ``sudo nft -f <dosya>`` TÜM kuralları
  yedektekiyle değiştirir (yalnızca elle, bilinçli kullanım için).
* Windows: ``netsh advfirewall export`` ile ``%ProgramData%\\Batcave\\backups\\*.wfw``.
  Geri yükleme: yönetici olarak ``netsh advfirewall import <dosya>``.

Yedek alınamazsa değişiklik YAPILMAZ. Klasör yalnızca root/Yöneticiler tarafından
yazılabilir; sembolik bağlantı ve başkasına ait klasör reddedilir. En yeni
``MAX_BACKUPS`` dosya tutulur. Uygulama tam sistem geri yüklemesini kendisi yapmaz:
bu, Batcave dışındaki (sonradan eklenmiş) kuralları da silebilir.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess  # noqa: S404 - sabit argv, shell yok
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from batcave.core.errors import BatcaveError
from batcave.i18n import tr

MAX_BACKUPS = 20
LINUX_DIR = Path("/var/lib/batcave/backups")
LINUX_SUFFIX = ".nft"
WINDOWS_SUFFIX = ".wfw"
_OP_RE = re.compile(r"[^a-z0-9_]+")
_NAME_RE = re.compile(r"^\d{8}T\d{6}Z(-\d+)?-[a-z0-9_]{1,40}\.(nft|wfw)$")

Runner = Callable[..., Any]


class BackupError(BatcaveError):
    """Yedek alınamadı; değişiklik yapılmadı."""


def windows_dir() -> Path:  # pragma: no cover - Windows
    base = os.environ.get("ProgramData") or r"C:\ProgramData"
    return Path(base) / "Batcave" / "backups"


def _stamp(now: datetime | None = None) -> str:
    return (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")


def _safe_op(op: str) -> str:
    return _OP_RE.sub("_", op.lower()).strip("_")[:40] or "islem"


def prepare_dir(path: Path) -> Path:
    """Yedek klasörünü oluşturur ve güvenliğini doğrular (POSIX: sahibi biz, 0700)."""
    try:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        info = path.lstat()
    except OSError as exc:
        raise BackupError(tr("Yedek klasörü hazırlanamadı ({path}): {exc}", path=path,
                             exc=exc)) from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise BackupError(tr("Yedek klasörü güvenli değil (bağlantı veya dosya): {path}",
                             path=path))
    geteuid = getattr(os, "geteuid", None)              # yalnızca POSIX'te var
    if geteuid is not None:
        if info.st_uid != geteuid():
            raise BackupError(tr("Yedek klasörü başka bir kullanıcıya ait: {path}", path=path))
        if info.st_mode & 0o077:
            path.chmod(0o700)
    return path


def new_path(directory: Path, op: str, suffix: str, now: datetime | None = None) -> Path:
    base = f"{_stamp(now)}-{_safe_op(op)}"
    candidate = directory / f"{base}{suffix}"
    n = 1
    while candidate.exists():
        candidate = directory / f"{_stamp(now)}-{n}-{_safe_op(op)}{suffix}"
        n += 1
    return candidate


def _write_new(path: Path, text: str) -> None:
    """Yeni dosyayı yalnızca sahibine okunur yazar; var olan dosyanın/bağlantının üzerine
    yazmaz (O_EXCL, O_NOFOLLOW)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def linux_backup_text(ruleset_text: str, op: str, now: datetime | None = None) -> str:
    when = (now or datetime.now(UTC)).isoformat(timespec="seconds")
    return (
        f"# Batcave firewall yedeği - {when} - işlem: {_safe_op(op)}\n"
        "# Geri yükleme (TÜM kuralları bu yedektekiyle değiştirir): sudo nft -f <bu dosya>\n"
        "flush ruleset\n"
        f"{ruleset_text}"
    )


def backup_linux(runner: Any, op: str, directory: Path = LINUX_DIR,
                 now: datetime | None = None) -> Path:
    """``runner``: ``NftRunner`` (``list_ruleset_text``)."""
    try:
        text = runner.list_ruleset_text()
    except BatcaveError as exc:
        raise BackupError(tr("Yedek için kurallar okunamadı: {exc}", exc=exc)) from exc
    target = new_path(prepare_dir(directory), op, LINUX_SUFFIX, now)
    try:
        _write_new(target, linux_backup_text(text, op, now))
    except OSError as exc:
        raise BackupError(tr("Yedek yazılamadı ({target}): {exc}", target=target, exc=exc)) from exc
    prune(directory)
    return target


def netsh_export_argv(netsh: str, target: Path) -> list[str]:
    return [netsh, "advfirewall", "export", str(target)]


def backup_windows(netsh: str, op: str, directory: Path | None = None,
                   runner: Runner = subprocess.run, now: datetime | None = None) -> Path:
    directory = prepare_dir(directory or windows_dir())
    target = new_path(directory, op, WINDOWS_SUFFIX, now)
    try:
        res = runner(netsh_export_argv(netsh, target), capture_output=True, text=True,
                     timeout=60, check=False, shell=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BackupError(tr("Windows Firewall yedeği alınamadı: {exc}", exc=exc)) from exc
    if res.returncode != 0 or not target.exists():
        out = (res.stdout or res.stderr or "").strip()[:300]
        raise BackupError(tr("Windows Firewall yedeği alınamadı (netsh {returncode}): {out}",
                             returncode=res.returncode, out=out))
    prune(directory)
    return target


def list_backups(directory: Path) -> list[Path]:
    """Batcave'in oluşturduğu yedekler, en yeni önce (başka dosyalara dokunulmaz)."""
    if not directory.is_dir():
        return []
    files = [p for p in directory.iterdir()
             if p.is_file() and not p.is_symlink() and _NAME_RE.match(p.name)]
    return sorted(files, key=lambda p: p.name, reverse=True)


def prune(directory: Path, keep: int = MAX_BACKUPS) -> list[Path]:
    removed = []
    for old in list_backups(directory)[keep:]:
        old.unlink()
        removed.append(old)
    return removed
