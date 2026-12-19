"""VirusTotal v3 genel API istemcisi (kullanıcının kendi ücretsiz anahtarıyla).

Parmak izi sorgusu dosyanın kendisini göndermez. Yükleme yalnızca kullanıcı her dosya
için ayrıca onay verdiğinde yapılır; yüklenen dosyalar VirusTotal ortaklarıyla paylaşılır.
Genel API sınırı: dakikada 4, günde 500 istek, ticari olmayan kullanım.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from batcave.i18n import tr

API_ROOT = "https://www.virustotal.com/api/v3"
GUI_FILE_URL = "https://www.virustotal.com/gui/file/{sha256}"
DIRECT_UPLOAD_LIMIT = 32 * 1024 * 1024
MAX_UPLOAD = 200 * 1024 * 1024
REQUESTS_PER_MINUTE = 4
TIMEOUT = 30.0
KEY_FILE_NAME = "virustotal.key"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_KEY = re.compile(r"^[0-9a-f]{64}$")
_ANALYSIS_ID = re.compile(r"^[A-Za-z0-9=_:+/\-]{8,200}$")


class VirusTotalError(RuntimeError):
    pass


class InvalidKeyError(VirusTotalError):
    pass


class QuotaError(VirusTotalError):
    pass


@dataclass(frozen=True, slots=True)
class Verdict:
    sha256: str
    malicious: int
    suspicious: int
    harmless: int
    undetected: int
    type_description: str
    names: tuple[str, ...]
    threat_label: str
    last_analysis: int

    @property
    def engines(self) -> int:
        return self.malicious + self.suspicious + self.harmless + self.undetected

    @property
    def link(self) -> str:
        return GUI_FILE_URL.format(sha256=self.sha256)


@dataclass(frozen=True, slots=True)
class Lookup:
    sha256: str
    verdict: Verdict | None

    @property
    def known(self) -> bool:
        return self.verdict is not None


def validate_key(key: str) -> str:
    key = key.strip()
    if not _KEY.fullmatch(key):
        raise InvalidKeyError(tr("API anahtarı 64 karakterlik onaltılık bir değer olmalı."))
    return key


def missing_key_text() -> str:
    return tr("VirusTotal API anahtarı girilmedi.")


def key_path(config_dir: Path) -> Path:
    return Path(config_dir) / KEY_FILE_NAME


def load_key(config_dir: Path) -> str | None:
    path = key_path(config_dir)
    try:
        text = path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return None
    return text or None


def save_key(config_dir: Path, key: str) -> None:
    """Anahtarı yalnızca kullanıcının okuyabileceği bir dosyaya yazar."""
    key = validate_key(key)
    folder = Path(config_dir)
    folder.mkdir(parents=True, exist_ok=True)
    path = key_path(folder)
    tmp = folder / f".{KEY_FILE_NAME}.{secrets.token_hex(4)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(key)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    if os.name != "nt":
        os.chmod(path, 0o600)


def delete_key(config_dir: Path) -> None:
    key_path(config_dir).unlink(missing_ok=True)


def safe_filename(name: str) -> str:
    return re.sub(r'[\r\n"\\]', "_", name) or "file"


class RateLimiter:
    def __init__(self, per_minute: int = REQUESTS_PER_MINUTE,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self._per_minute = per_minute
        self._clock = clock
        self._sleep = sleep
        self._stamps: deque[float] = deque()
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            now = self._clock()
            while self._stamps and now - self._stamps[0] >= 60.0:
                self._stamps.popleft()
            if len(self._stamps) >= self._per_minute:
                delay = 60.0 - (now - self._stamps[0])
                if delay > 0:
                    self._sleep(delay)
                now = self._clock()
                self._stamps.popleft()
            self._stamps.append(now)


Opener = Callable[[urllib.request.Request, float], Any]


def _default_opener(request: urllib.request.Request, timeout: float) -> Any:
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310


def _parse_verdict(sha256: str, body: dict[str, Any]) -> Verdict:
    attrs = (body.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    label = ((attrs.get("popular_threat_classification") or {})
             .get("suggested_threat_label") or "")
    names = tuple(str(n) for n in (attrs.get("names") or [])[:5])
    return Verdict(
        sha256=str(attrs.get("sha256") or sha256).lower(),
        malicious=int(stats.get("malicious", 0)),
        suspicious=int(stats.get("suspicious", 0)),
        harmless=int(stats.get("harmless", 0)),
        undetected=int(stats.get("undetected", 0)),
        type_description=str(attrs.get("type_description") or ""),
        names=names,
        threat_label=str(label),
        last_analysis=int(attrs.get("last_analysis_date") or 0),
    )


class VirusTotalClient:
    def __init__(self, api_key: str, *, opener: Opener | None = None,
                 limiter: RateLimiter | None = None,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self._key = validate_key(api_key)
        self._open = opener or _default_opener
        self._limiter = limiter or RateLimiter()
        self._sleep = sleep

    def _request(self, method: str, url: str, data: bytes | None = None,
                 content_type: str | None = None, timeout: float = TIMEOUT) -> dict[str, Any]:
        if not url.startswith("https://"):
            raise VirusTotalError(tr("Güvenli olmayan adres reddedildi."))
        headers = {"x-apikey": self._key, "accept": "application/json"}
        if content_type:
            headers["content-type"] = content_type
        req = urllib.request.Request(url, data=data, method=method, headers=headers)  # noqa: S310
        self._limiter.wait()
        try:
            with self._open(req, timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                text = tr("VirusTotal API anahtarı geçersiz veya yetkisiz.")
                raise InvalidKeyError(text) from exc
            if exc.code == 429:
                raise QuotaError(tr("VirusTotal istek sınırı aşıldı (dakikada 4, günde 500). "
                                    "Biraz sonra yeniden deneyin.")) from exc
            if exc.code == 404:
                raise
            raise VirusTotalError(tr("VirusTotal hata döndürdü: HTTP {code}",
                                     code=exc.code)) from exc
        except urllib.error.URLError as exc:
            raise VirusTotalError(tr("VirusTotal'e bağlanılamadı: {reason}",
                                     reason=exc.reason)) from exc
        except TimeoutError as exc:
            raise VirusTotalError(tr("VirusTotal yanıt vermedi (zaman aşımı).")) from exc
        try:
            parsed = json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VirusTotalError(tr("VirusTotal yanıtı okunamadı.")) from exc
        if not isinstance(parsed, dict):
            raise VirusTotalError(tr("VirusTotal yanıtı okunamadı."))
        return parsed

    def lookup(self, sha256: str) -> Lookup:
        sha256 = sha256.lower()
        if not _SHA256.fullmatch(sha256):
            raise ValueError(tr("Geçersiz SHA-256 değeri."))
        try:
            body = self._request("GET", f"{API_ROOT}/files/{sha256}")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return Lookup(sha256, None)
            raise
        return Lookup(sha256, _parse_verdict(sha256, body))

    def upload(self, path: Path) -> str:
        """Dosyayı yükler ve analiz kimliğini döndürür. Çağıran kullanıcı onayını almalıdır."""
        path = Path(path)
        size = path.stat().st_size
        if size > MAX_UPLOAD:
            raise VirusTotalError(tr("Dosya VirusTotal'e yüklenemeyecek kadar büyük (en çok "
                                     "200 MB)."))
        url = f"{API_ROOT}/files"
        if size > DIRECT_UPLOAD_LIMIT:
            body = self._request("GET", f"{API_ROOT}/files/upload_url")
            url = str(body.get("data") or "")
            if not url.startswith("https://"):
                raise VirusTotalError(tr("VirusTotal yükleme adresi alınamadı."))
        boundary = f"batcave{secrets.token_hex(12)}"
        safe_name = safe_filename(path.name)
        head = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
                f"filename=\"{safe_name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                ).encode()
        tail = f"\r\n--{boundary}--\r\n".encode("ascii")
        payload = head + path.read_bytes() + tail
        try:
            body = self._request("POST", url, payload,
                                 f"multipart/form-data; boundary={boundary}", timeout=300.0)
        except urllib.error.HTTPError as exc:
            raise VirusTotalError(tr("VirusTotal hata döndürdü: HTTP {code}",
                                     code=exc.code)) from exc
        analysis_id = str((body.get("data") or {}).get("id") or "")
        if not _ANALYSIS_ID.fullmatch(analysis_id):
            raise VirusTotalError(tr("VirusTotal analiz kimliği döndürmedi."))
        return analysis_id

    def wait_analysis(self, analysis_id: str, sha256: str, *, attempts: int = 10,
                      interval: float = 20.0,
                      cancelled: Callable[[], bool] = lambda: False) -> Lookup:
        if not _ANALYSIS_ID.fullmatch(analysis_id):
            raise ValueError(tr("Geçersiz analiz kimliği."))
        for _ in range(attempts):
            if cancelled():
                break
            try:
                body = self._request("GET", f"{API_ROOT}/analyses/{analysis_id}")
            except urllib.error.HTTPError as exc:
                raise VirusTotalError(tr("VirusTotal hata döndürdü: HTTP {code}",
                                         code=exc.code)) from exc
            status = ((body.get("data") or {}).get("attributes") or {}).get("status")
            if status == "completed":
                return self.lookup(sha256)
            self._sleep(interval)
        return Lookup(sha256.lower(), None)
