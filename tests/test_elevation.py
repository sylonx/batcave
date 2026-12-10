import json
import subprocess
from typing import Any

import pytest

from batcave import helper
from batcave.core.errors import PrivilegeError
from batcave.core.platform_info import OSFamily
from batcave.services.elevation import ElevationService, build_request


class FakeRunner:
    """subprocess.run yerine gecer; hiçbir gerçek süreç baslatilmaz."""

    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr
        self.calls: list[tuple[list[str], dict[str, Any]]] = []

    def __call__(self, argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append((argv, kw))
        return subprocess.CompletedProcess(argv, self.returncode, self.stdout, self.stderr)


def _which(name: str) -> str | None:
    return {"pkexec": "/usr/bin/pkexec"}.get(name)


def test_build_request_rejects_unknown_operation() -> None:
    with pytest.raises(PrivilegeError):
        build_request("rm -rf /")


def test_linux_uses_pkexec_argv_without_shell() -> None:
    ok = json.dumps({"ok": True, "result": {"privilege": "elevated"}})
    runner = FakeRunner(stdout=ok)
    svc = ElevationService(OSFamily.LINUX, runner=runner, which=_which)
    res = svc.run("ping")
    assert res.ok and res.result["privilege"] == "elevated"
    argv, kw = runner.calls[0]
    assert argv[0] == "/usr/bin/pkexec"
    assert argv[-2:] == ["-m", "batcave.helper"]
    assert kw["shell"] is False
    assert json.loads(kw["input"])["operation"] == "ping"


def test_linux_user_cancel_raises() -> None:
    svc = ElevationService(OSFamily.LINUX, runner=FakeRunner(returncode=126), which=_which)
    with pytest.raises(PrivilegeError, match="iptal"):
        svc.run("ping")


def test_linux_helper_failure_raises() -> None:
    svc = ElevationService(
        OSFamily.LINUX, runner=FakeRunner(returncode=1, stderr="boom"), which=_which
    )
    with pytest.raises(PrivilegeError, match="boom"):
        svc.run("ping")


def test_linux_invalid_response_raises() -> None:
    svc = ElevationService(OSFamily.LINUX, runner=FakeRunner(stdout="not json"), which=_which)
    with pytest.raises(PrivilegeError):
        svc.run("ping")


def test_linux_without_pkexec() -> None:
    svc = ElevationService(OSFamily.LINUX, runner=FakeRunner(), which=lambda _: None)
    supported, reason = svc.is_supported()
    assert not supported and "pkexec" in reason
    with pytest.raises(PrivilegeError):
        svc.run("ping")


# ---- helper (dogrudan, yetkisiz cagrilir) ------------------------------------

def _req(**kw: Any) -> str:
    return json.dumps({"version": helper.PROTOCOL_VERSION, **kw})


def test_helper_ping() -> None:
    res = helper.handle_request(_req(operation="ping", params={}))
    assert res["ok"] is True
    assert res["result"]["privilege"] in {"standard", "elevated", "unknown"}


@pytest.mark.parametrize(
    "raw",
    [
        "garbage",
        "[]",
        json.dumps({"version": 999, "operation": "ping"}),
        _req(operation="shutdown"),
        _req(operation="ping", params=[1, 2]),
        _req(operation="ping", params={"x": 1}),
        _req(operation="ping", params={}, pad="a" * (helper.MAX_REQUEST_BYTES + 1)),
    ],
)
def test_helper_rejects_bad_requests(raw: str) -> None:
    res = helper.handle_request(raw)
    assert res["ok"] is False
    assert res["error"]


def test_helper_main_file_mode(tmp_path: Any) -> None:
    from batcave.services.elevation import request_digest

    req, resp = tmp_path / "req.json", tmp_path / "resp.json"
    raw = _req(operation="ping", params={})
    req.write_text(raw)
    digest = request_digest(raw)
    assert helper.main(["--request-file", str(req), "--request-sha256", digest,
                        "--response-file", str(resp)]) == 0
    assert json.loads(resp.read_text())["ok"] is True


def test_helper_file_mode_rejects_tampered_or_unsigned_request(tmp_path: Any) -> None:
    """Windows/UAC: istek dosyası yükseltme sırasında değiştirilirse reddedilir."""
    from batcave.services.elevation import request_digest

    req, resp = tmp_path / "req.json", tmp_path / "resp.json"
    original = _req(operation="ping", params={})
    req.write_text(_req(operation="windows.remove_all", params={}))   # değiştirildi
    helper.main(["--request-file", str(req), "--request-sha256", request_digest(original),
                 "--response-file", str(resp)])
    out = json.loads(resp.read_text())
    assert out["ok"] is False and "değiştirilmiş" in out["error"]
    helper.main(["--request-file", str(req), "--response-file", str(resp)])
    assert json.loads(resp.read_text())["ok"] is False


# ---- Windows UAC akışı (gerçek UAC yok; _shell_execute_runas sahte) -----------------------


def _fake_runas(monkeypatch: pytest.MonkeyPatch, write: bool = True, code: int = 0) -> list[Any]:
    from pathlib import Path

    from batcave.services import elevation as el

    seen: list[Any] = []

    def runas(exe: str, params: list[str]) -> int:
        resp = Path(params[params.index("--response-file") + 1])
        # Yükseltilmiş süreç başlamadan önce yanıt dosyası KULLANICI tarafından oluşturulmuş
        # olmalı (yoksa sahibi Administrators olur ve uygulama okuyamaz: Errno 13).
        seen.append((resp.exists(), resp.stat().st_size if resp.exists() else None))
        if write:
            req = Path(params[params.index("--request-file") + 1])
            digest = params[params.index("--request-sha256") + 1]
            out = json.dumps(helper._handle_file_request(req, digest))
            with resp.open("w", encoding="utf-8") as fh:   # mevcut dosyanın içeriği yazılır
                fh.write(out)
        return code

    monkeypatch.setattr(el, "_shell_execute_runas", runas)
    return seen


def test_windows_response_file_precreated_by_user(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _fake_runas(monkeypatch)
    res = ElevationService(OSFamily.WINDOWS).run("ping")
    assert res.ok and res.result["privilege"] in ("elevated", "standard")
    assert seen == [(True, 0)]


def test_windows_empty_response_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_runas(monkeypatch, write=False)
    with pytest.raises(PrivilegeError, match="yanıt üretmedi"):
        ElevationService(OSFamily.WINDOWS).run("ping")


def test_windows_helper_exit_code_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_runas(monkeypatch, write=False, code=1223)
    with pytest.raises(PrivilegeError, match="1223"):
        ElevationService(OSFamily.WINDOWS).run("ping")
