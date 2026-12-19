from __future__ import annotations

import io
import json
import os
import stat
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from batcave.gui.data.file_check import DemoFileCheckProvider, LiveFileCheckProvider
from batcave.i18n import tr
from batcave.services import virustotal as vt
from batcave.services.file_inspector import Level, inspect

KEY = "a" * 64
SHA = "b" * 64


def _titles(path: Path) -> list[str]:
    return [f.title for f in inspect(path).findings]


def test_real_pdf_is_clean(tmp_path: Path) -> None:
    p = tmp_path / "rapor.pdf"
    p.write_bytes(b"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n%%EOF\n")
    r = inspect(p)
    assert r.kind == "pdf"
    assert r.level is Level.INFO
    assert r.findings == []
    assert len(r.sha256) == 64 and len(r.md5) == 32


def test_pdf_named_file_that_is_an_exe_is_dangerous(tmp_path: Path) -> None:
    p = tmp_path / "fatura.pdf"
    p.write_bytes(b"MZ\x90\x00" + b"\x00" * 200)
    r = inspect(p)
    assert r.kind == "pe"
    assert r.level is Level.DANGER
    assert tr("Uzantı ile içerik uyuşmuyor") in _titles(p)


def test_pdf_without_signature_is_flagged(tmp_path: Path) -> None:
    p = tmp_path / "belge.pdf"
    p.write_bytes(b"merhaba bu bir pdf degil")
    assert tr("İçerik beklenen biçimde değil") in _titles(p)


def test_pdf_active_content_and_hidden_names(tmp_path: Path) -> None:
    p = tmp_path / "x.pdf"
    p.write_bytes(b"%PDF-1.4\n<< /OpenAction 5 0 R /J#61vaScript (app.alert(1)) "
                  b"/Launch /EmbeddedFile >>\n%%EOF")
    r = inspect(p)
    titles = [f.title for f in r.findings]
    assert tr("PDF içinde JavaScript var") in titles
    assert tr("PDF program başlatmaya çalışıyor") in titles
    assert tr("PDF açılınca otomatik eylem çalıştırıyor") in titles
    assert tr("PDF içinde gömülü dosya var") in titles
    assert tr("PDF'de gizlenmiş anahtar kelimeler var") in titles
    assert r.level is Level.DANGER


def test_double_extension_and_rtlo(tmp_path: Path) -> None:
    p = tmp_path / "cv.pdf.exe"
    p.write_bytes(b"MZ" + b"\x00" * 64)
    assert tr("İkili uzantı: .{a}.{b}", a="pdf", b="exe") in _titles(p)
    q = tmp_path / "foto\u202egpj.exe"
    q.write_bytes(b"MZ" + b"\x00" * 64)
    r = inspect(q)
    assert tr("Dosya adında yön değiştiren gizli karakter var") in [f.title for f in r.findings]
    assert r.level is Level.DANGER


def test_docm_and_vba_project_are_macros(tmp_path: Path) -> None:
    p = tmp_path / "rapor.docx"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("[Content_Types].xml", "<x/>")
        zf.writestr("word/vbaProject.bin", b"\x00")
    assert tr("Belgede makro var") in _titles(p)


def test_ole_macro(tmp_path: Path) -> None:
    p = tmp_path / "eski.doc"
    p.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 100
                  + "_VBA_PROJECT".encode("utf-16-le"))
    r = inspect(p)
    assert r.kind == "ole"
    assert tr("Belgede makro var") in [f.title for f in r.findings]


def test_zip_with_executable_and_traversal(tmp_path: Path) -> None:
    p = tmp_path / "paket.zip"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("oku.txt", "x")
        zf.writestr("setup.exe", b"MZ")
        zf.writestr("../../evil.sh", "x")
    titles = _titles(p)
    assert tr("Arşivde çalıştırılabilir dosya var") in titles
    assert tr("Arşivde klasör dışına yazmaya çalışan yol var") in titles


def test_text_and_empty_files(tmp_path: Path) -> None:
    t = tmp_path / "not.txt"
    t.write_text("merhaba dünya", encoding="utf-8")
    assert inspect(t).kind == "text"
    assert inspect(t).findings == []
    e = tmp_path / "bos.bin"
    e.write_bytes(b"")
    assert inspect(e).kind == "empty"


def test_executable_with_right_extension_still_warns(tmp_path: Path) -> None:
    p = tmp_path / "kurulum.exe"
    p.write_bytes(b"MZ" + b"\x00" * 64)
    r = inspect(p)
    assert r.level is Level.WARNING
    assert tr("Çalıştırılabilir dosya") in [f.title for f in r.findings]


def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        inspect(tmp_path / "yok.pdf")


def test_key_is_saved_user_only_and_validated(tmp_path: Path) -> None:
    with pytest.raises(vt.InvalidKeyError):
        vt.save_key(tmp_path, "kisa")
    vt.save_key(tmp_path, KEY.upper().lower())
    assert vt.load_key(tmp_path) == KEY
    if os.name != "nt":
        mode = stat.S_IMODE(vt.key_path(tmp_path).stat().st_mode)
        assert mode == 0o600
    assert [p.name for p in tmp_path.iterdir()] == [vt.KEY_FILE_NAME]
    vt.delete_key(tmp_path)
    assert vt.load_key(tmp_path) is None


class _Resp:
    def __init__(self, body: Any) -> None:
        self._raw = json.dumps(body).encode()

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> _Resp:
        return self

    def __exit__(self, *a: object) -> None:
        return None


def _http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://x", code, "err", None, io.BytesIO(b""))  # type: ignore[arg-type]


class FakeOpener:
    def __init__(self, routes: dict[tuple[str, str], Any]) -> None:
        self.routes = routes
        self.calls: list[urllib.request.Request] = []

    def __call__(self, req: urllib.request.Request, timeout: float) -> _Resp:
        self.calls.append(req)
        key = (req.get_method(), req.full_url)
        result = self.routes[key]
        if callable(result):
            result = result()
        if isinstance(result, Exception):
            raise result
        return _Resp(result)


class NoLimit(vt.RateLimiter):
    def wait(self) -> None:
        return None


def _client(routes: dict[tuple[str, str], Any]) -> tuple[vt.VirusTotalClient, FakeOpener]:
    opener = FakeOpener(routes)
    return vt.VirusTotalClient(KEY, opener=opener, limiter=NoLimit(), sleep=lambda s: None), opener


REPORT = {"data": {"attributes": {
    "sha256": SHA, "last_analysis_stats": {"malicious": 3, "suspicious": 1, "harmless": 0,
                                           "undetected": 60},
    "type_description": "Win32 EXE", "names": ["a.exe"], "last_analysis_date": 1700000000,
    "popular_threat_classification": {"suggested_threat_label": "trojan.x"}}}}


def test_lookup_known_and_unknown() -> None:
    client, opener = _client({("GET", f"{vt.API_ROOT}/files/{SHA}"): REPORT})
    res = client.lookup(SHA.upper())
    assert res.known and res.verdict is not None
    assert res.verdict.malicious == 3 and res.verdict.engines == 64
    assert res.verdict.threat_label == "trojan.x"
    assert res.verdict.link.endswith(SHA)
    assert opener.calls[0].get_header("X-apikey") == KEY
    assert opener.calls[0].data is None
    client2, _ = _client({("GET", f"{vt.API_ROOT}/files/{SHA}"): _http_error(404)})
    assert client2.lookup(SHA).known is False


@pytest.mark.parametrize(("code", "exc"), [(401, vt.InvalidKeyError), (429, vt.QuotaError),
                                           (500, vt.VirusTotalError)])
def test_lookup_errors(code: int, exc: type[Exception]) -> None:
    client, _ = _client({("GET", f"{vt.API_ROOT}/files/{SHA}"): _http_error(code)})
    with pytest.raises(exc):
        client.lookup(SHA)


def test_lookup_rejects_bad_hash() -> None:
    client, opener = _client({})
    with pytest.raises(ValueError):
        client.lookup("../../users")
    assert opener.calls == []


def test_upload_and_poll(tmp_path: Path) -> None:
    f = tmp_path / "a b.bin"
    f.write_bytes(b"icerik")
    states = iter(["queued", "completed"])
    client, opener = _client({
        ("POST", f"{vt.API_ROOT}/files"): {"data": {"id": "ZGVtby1pZA=="}},
        ("GET", f"{vt.API_ROOT}/analyses/ZGVtby1pZA=="):
            lambda: {"data": {"attributes": {"status": next(states)}}},
        ("GET", f"{vt.API_ROOT}/files/{SHA}"): REPORT,
    })
    analysis = client.upload(f)
    body = opener.calls[0].data
    assert isinstance(body, bytes) and b"icerik" in body and b'filename="a b.bin"' in body
    res = client.wait_analysis(analysis, SHA)
    assert res.known


def test_upload_filename_cannot_break_multipart_header() -> None:
    assert vt.safe_filename('a"b\r\nX: y\\.bin') == "a_b__X: y_.bin"
    assert vt.safe_filename("") == "file"


def test_large_upload_uses_upload_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = tmp_path / "big.bin"
    f.write_bytes(b"x" * 10)
    monkeypatch.setattr(vt, "DIRECT_UPLOAD_LIMIT", 5)
    client, opener = _client({
        ("GET", f"{vt.API_ROOT}/files/upload_url"): {"data": "https://upload.example/u1"},
        ("POST", "https://upload.example/u1"): {"data": {"id": "abcdefgh12"}},
    })
    assert client.upload(f) == "abcdefgh12"
    bad, _ = _client({("GET", f"{vt.API_ROOT}/files/upload_url"): {"data": "http://x"}})
    with pytest.raises(vt.VirusTotalError):
        bad.upload(f)


def test_wait_stops_when_cancelled() -> None:
    client, opener = _client({})
    res = client.wait_analysis("abcdefgh12", SHA, cancelled=lambda: True)
    assert res.known is False and opener.calls == []


def test_rate_limiter_waits_after_four_requests() -> None:
    now = [0.0]
    slept: list[float] = []

    def sleep(s: float) -> None:
        slept.append(s)
        now[0] += s

    lim = vt.RateLimiter(4, clock=lambda: now[0], sleep=sleep)
    for _ in range(4):
        lim.wait()
        now[0] += 1
    lim.wait()
    assert slept == [56.0]


def test_live_provider_uses_saved_key(tmp_path: Path) -> None:
    made: list[str] = []

    def factory(key: str) -> vt.VirusTotalClient:
        made.append(key)
        client, _ = _client({("GET", f"{vt.API_ROOT}/files/{SHA}"): _http_error(404)})
        return client

    prov = LiveFileCheckProvider(tmp_path, client_factory=factory)
    assert prov.has_key() is False
    with pytest.raises(vt.InvalidKeyError):
        prov.lookup(SHA)
    prov.save_key(KEY)
    assert prov.has_key()
    assert prov.lookup(SHA).known is False
    assert made == [KEY]


class FakeProvider(DemoFileCheckProvider):
    def __init__(self) -> None:
        super().__init__()
        self.uploads: list[Path] = []
        self.lookups: list[str] = []
        self.result: vt.Lookup | None = None

    def lookup(self, sha256: str) -> vt.Lookup:
        self.lookups.append(sha256)
        return self.result or vt.Lookup(sha256, None)

    def upload_and_wait(self, path: Path, sha256: str,
                        cancelled: Callable[[], bool]) -> vt.Lookup:
        self.uploads.append(path)
        return vt.Lookup(sha256, vt._parse_verdict(sha256, REPORT))


def _page(qtbot: Any, prov: FakeProvider) -> Any:
    from batcave.gui.pages.file_check import FileCheckPage

    page = FileCheckPage(prov)
    qtbot.addWidget(page)
    page.resize(1000, 900)
    page.show()
    return page


def test_page_shows_report_and_flow(qtbot: Any, tmp_path: Path) -> None:
    prov = FakeProvider()
    page = _page(qtbot, prov)
    assert not page.result_card.isVisible()
    f = tmp_path / "fatura.pdf"
    f.write_bytes(b"MZ" + b"\x00" * 64)
    page.check_file(f)
    qtbot.waitUntil(lambda: page.report is not None)
    assert page.verdict.text() == tr("Tehlikeli işaretler var")
    assert tr("Windows programı (PE)") in page.meta.text()
    assert not page.lookup_button.isEnabled()
    page.key_field.input.setText("yanlis")
    page._save_key()
    assert not prov.has_key()
    page.key_field.input.setText(KEY)
    page._save_key()
    assert prov.has_key() and page.lookup_button.isEnabled()
    page.lookup()
    qtbot.waitUntil(lambda: page.lookup_result is not None)
    assert page.vt_badge.text() == tr("Bilinmiyor")
    assert page.upload_button.isVisible() and page.upload_button.isEnabled()

    asked: list[str] = []
    page.confirm_upload = lambda r: asked.append(r.path.name) or False
    page.upload()
    assert asked == ["fatura.pdf"] and prov.uploads == []

    events: list[tuple[str, str]] = []
    page.event_recorded.connect(lambda t, a: events.append((t, a)))
    page.confirm_upload = lambda r: True
    page.upload()
    qtbot.waitUntil(lambda: bool(page.lookup_result and page.lookup_result.known))
    assert prov.uploads == [f]
    assert events and "fatura.pdf" in events[0][0]
    assert page.vt_badge.text() == tr("Zararlı")
    assert page.report_button.isVisible()
    assert not page.upload_button.isVisible()


def test_page_read_error_is_shown(qtbot: Any, tmp_path: Path) -> None:
    page = _page(qtbot, FakeProvider())
    page.check_file(tmp_path / "yok.pdf")
    qtbot.waitUntil(lambda: page.verdict.text() == tr("Okunamadı"))
    assert page.report is None
    assert tr("Dosya okunamadı: {exc}", exc="").strip(": ") in page.meta.text()
