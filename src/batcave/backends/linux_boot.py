"""Linux: kalıcı Batcave kurallarını açılışta geri yükleyen systemd servisi (ürün Phase 3).

nftables kuralları bellekte durur ve yeniden başlatmada kaybolur. Kalıcı kurallar için:

* Yetkili yardımcı süreç, her değişiklikten sonra ``/var/lib/batcave/permanent-rules.json``
  dosyasını yeniden yazar. Dosya yalnızca ``inet batcave`` tablosunu ve KALICI kuralları
  içerir (geçici kurallar yazılmaz; böylece yeniden başlatmada silinirler).
* ``batcave-restore.service`` açılışta yalnızca ``nft -j -f <dosya>`` çalıştırır. Açılışta
  Python ya da kullanıcının yazabildiği bir dosyadaki kod root olarak ÇALIŞTIRILMAZ.
* Servis yalnızca kullanıcı onayıyla kurulur ve tek işlemle kaldırılabilir.

Dosya yolları ve komut çalıştırıcı parametre olarak verilir; testler gerçek sisteme dokunmaz.
"""

from __future__ import annotations

import json
import os
import subprocess  # noqa: S404 - argv listesiyle, shell olmadan
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from batcave.backends import nft
from batcave.core.errors import BatcaveError, ValidationError
from batcave.i18n import tr

UNIT_NAME = "batcave-restore.service"
TRUSTED_NFT_DIRS = ("/usr/sbin", "/sbin", "/usr/bin", "/bin")
SYSTEMCTL_CANDIDATES = ("/usr/bin/systemctl", "/bin/systemctl")


class BootHookError(BatcaveError):
    """Açılış servisi kurulamadı/kaldırılamadı."""


@dataclass(frozen=True, slots=True)
class LinuxBootPaths:
    unit: Path = Path("/etc/systemd/system") / UNIT_NAME
    state_dir: Path = Path("/var/lib/batcave")

    @property
    def rules_file(self) -> Path:
        return self.state_dir / "permanent-rules.json"


DEFAULT_PATHS = LinuxBootPaths()


def is_installed(paths: LinuxBootPaths | None = None) -> bool:
    """Yetki gerektirmez: unit dosyası herkes tarafından okunabilir."""
    paths = paths or DEFAULT_PATHS
    return paths.unit.is_file()


def _trusted_nft(nft_path: str) -> str:
    p = PurePosixPath(nft_path)       # her zaman Linux yolu (Windows'ta test edilirken de)
    if not p.is_absolute() or str(p.parent) not in TRUSTED_NFT_DIRS:
        raise ValidationError(tr("Güvenilmeyen nft yolu: {nft_path}", nft_path=nft_path))
    return str(p)


def unit_text(nft_path: str, paths: LinuxBootPaths | None = None) -> str:
    paths = paths or DEFAULT_PATHS
    nft_bin = _trusted_nft(nft_path)
    return f"""[Unit]
Description=Batcave: kalıcı firewall kurallarını geri yükle (yalnızca inet batcave tablosu)
Documentation=https://github.com/sylonx/batcave
DefaultDependencies=no
After=nftables.service firewalld.service
# nftables.service yeniden başlatılınca ("flush ruleset") kalıcı kurallar yeniden yüklenir.
PartOf=nftables.service
Before=network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target
RequiresMountsFor={paths.state_dir}
ConditionPathExists={paths.rules_file}

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={nft_bin} -j -f {paths.rules_file}

[Install]
WantedBy=sysinit.target
"""


def restore_document(items: list[nft.NftItem]) -> dict[str, list[nft.NftItem]]:
    """Mevcut ruleset'ten açılışta uygulanacak belge: tablo sıfırdan, yalnızca kalıcı kurallar.

    "add table" + "delete table" + yeniden oluşturma tek işlemdir: tablo varsa da yoksa da
    sonuç aynıdır ve başka tablolara dokunulmaz.
    """
    table = {"family": nft.TABLE_FAMILY, "name": nft.TABLE_NAME}
    commands: list[nft.NftItem] = [{"add": {"table": dict(table)}},
                                   {"delete": {"table": dict(table)}}]
    commands.extend(nft.setup_commands())
    for rule in nft.own_rules(items):
        if not rule.temporary:
            commands.extend(nft.rule_commands(rule))
    nft._assert_own_table_only(commands)  # savunma: dosya başka tabloya dokunamaz
    return {"nftables": commands}


def _write_private(path: Path, text: str, mode: int) -> None:
    """Atomik yazma: önce geçici dosya, sonra yer değiştirme."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def sync(items: list[nft.NftItem], paths: LinuxBootPaths | None = None) -> bool:
    """Servis kuruluysa kalıcı kural dosyasını günceller. Yazdıysa True."""
    paths = paths or DEFAULT_PATHS
    if not is_installed(paths):
        return False
    _write_private(paths.rules_file, json.dumps(restore_document(items), ensure_ascii=False),
                   0o600)
    return True


def _systemctl(*args: str) -> None:
    exe = next((c for c in SYSTEMCTL_CANDIDATES if Path(c).is_file()), None)
    if exe is None:
        raise BootHookError(tr("systemctl bulunamadı; bu sistem systemd kullanmıyor olabilir."))
    proc = subprocess.run([exe, *args], capture_output=True, text=True, timeout=30,  # noqa: S603
                          check=False, shell=False)
    if proc.returncode != 0:
        raise BootHookError(tr("systemctl {v0} başarısız: {v1}", v0=' '.join(args),
                               v1=proc.stderr.strip()[:300]))


def install(items: list[nft.NftItem], nft_path: str, paths: LinuxBootPaths | None = None,
            systemctl: Callable[..., None] | None = None) -> None:
    """Servisi kurar ve etkinleştirir (başlatmaz: kurallar zaten yüklü)."""
    paths = paths or DEFAULT_PATHS
    run = systemctl or _systemctl
    text = unit_text(nft_path, paths)
    _write_private(paths.rules_file, json.dumps(restore_document(items), ensure_ascii=False),
                   0o600)
    _write_private(paths.unit, text, 0o644)
    try:
        run("daemon-reload")
        run("enable", UNIT_NAME)
    except BaseException:
        paths.unit.unlink(missing_ok=True)
        raise


def uninstall(paths: LinuxBootPaths | None = None,
              systemctl: Callable[..., None] | None = None) -> bool:
    """Servisi ve kural dosyasını kaldırır. Firewall'daki kurallara dokunmaz."""
    paths = paths or DEFAULT_PATHS
    run = systemctl or _systemctl
    if not is_installed(paths):
        paths.rules_file.unlink(missing_ok=True)
        return False
    run("disable", UNIT_NAME)
    paths.unit.unlink(missing_ok=True)
    paths.rules_file.unlink(missing_ok=True)
    run("daemon-reload")
    return True
