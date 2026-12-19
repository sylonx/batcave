"""Dosya Denetimi sayfasının veri kaynağı: yerel denetim ve VirusTotal sorgusu."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Protocol

from batcave.services import virustotal as vt
from batcave.services.file_inspector import FileReport, inspect


class FileCheckProvider(Protocol):
    def inspect(self, path: Path) -> FileReport: ...
    def has_key(self) -> bool: ...
    def save_key(self, key: str) -> None: ...
    def delete_key(self) -> None: ...
    def lookup(self, sha256: str) -> vt.Lookup: ...
    def upload_and_wait(self, path: Path, sha256: str,
                        cancelled: Callable[[], bool]) -> vt.Lookup: ...


class LiveFileCheckProvider:
    """Anahtar kullanıcının ayar klasöründe yalnızca kendisinin okuyabildiği dosyada durur."""

    def __init__(self, config_dir: Path,
                 client_factory: Callable[[str], vt.VirusTotalClient] = vt.VirusTotalClient
                 ) -> None:
        self._config_dir = Path(config_dir)
        self._factory = client_factory
        self._client: vt.VirusTotalClient | None = None
        self._client_key: str | None = None

    def inspect(self, path: Path) -> FileReport:
        return inspect(path)

    def has_key(self) -> bool:
        return vt.load_key(self._config_dir) is not None

    def save_key(self, key: str) -> None:
        vt.save_key(self._config_dir, key)
        self._client = None

    def delete_key(self) -> None:
        vt.delete_key(self._config_dir)
        self._client = None

    def _vt(self) -> vt.VirusTotalClient:
        key = vt.load_key(self._config_dir)
        if key is None:
            raise vt.InvalidKeyError(vt.missing_key_text())
        if self._client is None or self._client_key != key:
            self._client = self._factory(key)
            self._client_key = key
        return self._client

    def lookup(self, sha256: str) -> vt.Lookup:
        return self._vt().lookup(sha256)

    def upload_and_wait(self, path: Path, sha256: str,
                        cancelled: Callable[[], bool]) -> vt.Lookup:
        client = self._vt()
        analysis = client.upload(path)
        return client.wait_analysis(analysis, sha256, cancelled=cancelled)


class DemoFileCheckProvider:
    """Demo: dosyaları yerelde denetler, VirusTotal'e hiçbir şey göndermez."""

    def __init__(self) -> None:
        self._key = False

    def inspect(self, path: Path) -> FileReport:
        return inspect(path)

    def has_key(self) -> bool:
        return self._key

    def save_key(self, key: str) -> None:
        vt.validate_key(key)
        self._key = True

    def delete_key(self) -> None:
        self._key = False

    def lookup(self, sha256: str) -> vt.Lookup:
        return vt.Lookup(sha256, None)

    def upload_and_wait(self, path: Path, sha256: str,
                        cancelled: Callable[[], bool]) -> vt.Lookup:
        return vt.Lookup(sha256, None)
