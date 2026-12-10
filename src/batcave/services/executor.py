"""Yetkili islemleri calistiran katman.

* ``ElevatedExecutor``: her cagrida pkexec/UAC ile yardımcı sureci baslatir.
* ``LocalExecutor``: süreç zaten root/yönetici ise aynı süreçte çalıştırır
  (yine aynı whitelist ve dogrulamadan gecer).

Yardımcı surecin hata turu korunur: ``ValidationError`` GUI'ye
``ValidationError`` olarak doner.
"""

from __future__ import annotations

import logging
from typing import Any, Protocol

from batcave.core import errors
from batcave.services.elevation import ElevationResult, ElevationService

log = logging.getLogger(__name__)

_KINDS: dict[str, type[errors.BatcaveError]] = {
    "ValidationError": errors.ValidationError,
    "RuleNotFoundError": errors.RuleNotFoundError,
    "FeatureNotSupportedError": errors.FeatureNotSupportedError,
    "FeatureNotImplementedError": errors.FeatureNotImplementedError,
    "PrivilegeError": errors.PrivilegeError,
    "UnsupportedPlatformError": errors.UnsupportedPlatformError,
}


class Executor(Protocol):
    def __call__(self, operation: str, params: dict[str, Any]) -> dict[str, Any]: ...


def unwrap(res: ElevationResult, operation: str = "") -> dict[str, Any]:
    if res.ok:
        if res.result.get("backup"):
            log.info("Yetkili işlem %s öncesi tam yedek: %s", operation, res.result["backup"])
        return res.result
    log.error("Yetkili işlem başarısız: %s [%s] %s", operation, res.kind or "-", res.error)
    raise _KINDS.get(res.kind, errors.BatcaveError)(res.error)


class ElevatedExecutor:
    def __init__(self, service: ElevationService) -> None:
        self._service = service

    def __call__(self, operation: str, params: dict[str, Any]) -> dict[str, Any]:
        return unwrap(self._service.run(operation, params), operation)


class LocalExecutor:
    def __call__(self, operation: str, params: dict[str, Any]) -> dict[str, Any]:
        from batcave.helper import dispatch

        r = dispatch(operation, params)
        return unwrap(ElevationResult(bool(r["ok"]), r.get("result") or {},
                                      r.get("error", ""), r.get("kind", "")), operation)
