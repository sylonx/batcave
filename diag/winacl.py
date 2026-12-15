import socket
import subprocess
import time

import win32con
import win32security

from batcave import helper
from batcave.backends import log_export, packet_log
from batcave.services.connection_log import ConnectionLogImporter

F = str(log_export.windows_log_file())


def sh(*argv: str) -> None:
    print("$", " ".join(argv), flush=True)
    p = subprocess.run(argv, capture_output=True, text=True)
    print(p.stdout[-2500:], p.stderr[-1000:], "rc", p.returncode, flush=True)


def drops(n: int = 3) -> None:
    for _ in range(n):
        c = socket.socket()
        c.settimeout(1)
        try:
            c.connect(("1.1.1.1", 8080))
        except OSError:
            pass
        c.close()


def as_user(fn):
    tok = win32security.LogonUser("bcvtest", ".", "Bcv-T3st-9x!",
                                  win32con.LOGON32_LOGON_INTERACTIVE,
                                  win32con.LOGON32_PROVIDER_DEFAULT)
    win32security.ImpersonateLoggedOnUser(tok)
    try:
        return fn()
    except Exception as exc:
        return f"FAIL {exc!r}"
    finally:
        win32security.RevertToSelf()


def read_ok() -> str:
    with open(F, "rb") as fh:
        return f"READ OK {len(fh.read())}"


sh("net", "user", "bcvtest", "Bcv-T3st-9x!", "/add")
print(helper._windows_install_log_export())
sh("schtasks", "/query", "/tn", "\\Batcave\\AllowFirewallLogRead", "/v", "/fo", "list")
sh("netsh", "advfirewall", "firewall", "add", "rule", "name=bcvdiag", "dir=out",
   "action=block", "protocol=TCP", "remoteport=8080")
drops()
time.sleep(20)
print("after install:", as_user(read_ok))
sh("netsh", "advfirewall", "set", "allprofiles", "logging", "filename", F)
time.sleep(3)
print("after netsh reset:", as_user(read_ok))
time.sleep(75)
sh("icacls", F)
print("after task minute:", as_user(read_ok))


class Logs:
    def __init__(self) -> None:
        self.meta: dict[str, str] = {}
        self.events: list = []

    def get_meta(self, k):
        return self.meta.get(k)

    def set_meta(self, k, v):
        self.meta[k] = v

    def add(self, ev):
        ev = list(ev)
        self.events += ev
        return len(ev)

    def record(self, *a, **k):
        pass


class Mgr:
    class platform:
        from batcave.core.platform_info import OSFamily
        family = OSFamily.WINDOWS

    class backend:
        log_settings = staticmethod(packet_log.windows_log_settings)

    class rules:
        class store:
            @staticmethod
            def all():
                return []


logs = Logs()
imp = ConnectionLogImporter(Mgr(), logs)
print("status:", as_user(lambda: imp.status()))
drops()
time.sleep(20)
print("import as std user:", as_user(lambda: imp.import_new()))
print("events:", [(e.message, e.destination, e.port) for e in logs.events][:4])
