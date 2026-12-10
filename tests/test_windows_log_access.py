"""Windows: pfirewall.log yöneticiye bile kapalı olabilir (Errno 13). Yardımcı süreç dosyayı
yedekleme ayrıcalığıyla salt-okunur açar. Bu test hatayı gerçek Windows'ta yeniden üretir:
ACL'si yalnızca SYSTEM'e açık bir dosya normal open ile okunamaz, open_backup_read ile okunur.
Gerçek firewall günlüğüne dokunulmaz; geçici bir dosya kullanılır."""

from __future__ import annotations

import ctypes
import subprocess
import sys
from pathlib import Path

import pytest

from batcave.backends import packet_log as pl

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Yalnızca Windows")

LOG = "#Version: 1.5\n#Fields: date time action protocol\n2026-12-10 10:00:00 DROP TCP\n"


def _is_admin() -> bool:
    return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined,unused-ignore]


def test_windows_backup_read_opens_file_closed_to_admins(tmp_path: Path) -> None:
    if not _is_admin():
        pytest.skip("Yönetici gerekli (yedekleme ayrıcalığı)")
    f = tmp_path / "pfirewall.log"
    f.write_text(LOG, encoding="utf-8")
    # pfirewall.log gibi: yalnızca SYSTEM okuyabilir, Administrators dahil başka kimse.
    subprocess.run(["icacls", str(f), "/inheritance:r", "/grant:r", "*S-1-5-18:F"],
                   check=True, capture_output=True)
    try:
        with pytest.raises(PermissionError):
            f.read_text(encoding="utf-8")                 # hatanın kendisi (Errno 13)
        lines = pl.tail_lines(f, 100, opener=pl.open_backup_read)
        assert lines[-1].startswith("2026-12-10 10:00:00 DROP")
        assert pl.parse_pfirewall(lines)
    finally:
        subprocess.run(["icacls", str(f), "/reset"], check=False, capture_output=True)


def test_windows_backup_read_missing_file(tmp_path: Path) -> None:
    assert pl.tail_lines(tmp_path / "yok.log", 10, opener=pl.open_backup_read) == []
