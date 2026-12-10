"""Platforma uygun backend'i secer."""

from __future__ import annotations

from batcave.backends.base import FirewallBackend
from batcave.core.errors import UnsupportedPlatformError
from batcave.core.platform_info import OSFamily
from batcave.i18n import tr
from batcave.services.executor import Executor


def create_backend(family: OSFamily, executor: Executor | None = None) -> FirewallBackend:
    if family is OSFamily.WINDOWS:
        from batcave.backends.windows import WindowsFirewallBackend

        return WindowsFirewallBackend(executor=executor)
    if family is OSFamily.LINUX:
        from batcave.backends.linux import LinuxFirewallBackend

        return LinuxFirewallBackend(executor=executor)
    raise UnsupportedPlatformError(tr("Bu platform için backend yok: {family}", family=family))
