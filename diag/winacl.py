import socket
import subprocess
import time

import win32security
import win32con

from batcave import helper
from batcave.backends import log_export

F = str(log_export.windows_log_file())
D = str(log_export.windows_log_dir())


def sh(*argv: str) -> str:
    print("$", " ".join(argv), flush=True)
    p = subprocess.run(argv, capture_output=True, text=True)
    print(p.stdout[-2500:], p.stderr[-1000:], "rc", p.returncode, flush=True)
    return p.stdout


def drops(n: int = 3) -> None:
    for _ in range(n):
        c = socket.socket()
        c.settimeout(1)
        try:
            c.connect(("1.1.1.1", 8080))
        except OSError:
            pass
        c.close()


def as_user(path: str) -> str:
    tok = win32security.LogonUser("bcvtest", ".", "Bcv-T3st-9x!",
                                  win32con.LOGON32_LOGON_INTERACTIVE,
                                  win32con.LOGON32_PROVIDER_DEFAULT)
    win32security.ImpersonateLoggedOnUser(tok)
    try:
        with open(path, "rb") as fh:
            return f"READ OK {len(fh.read())}"
    except OSError as exc:
        return f"READ FAIL {exc}"
    finally:
        win32security.RevertToSelf()


sh("net", "user", "bcvtest", "Bcv-T3st-9x!", "/add")
helper._windows_install_log_export()
sh("netsh", "advfirewall", "firewall", "add", "rule", "name=bcvdiag", "dir=out",
   "action=block", "protocol=TCP", "remoteport=8080")
drops()
time.sleep(25)
sh("icacls", F)
print("std user (no grant):", as_user(F))
print("std user dir list ok:", __import__("os").listdir(D))
sh("icacls", F, "/grant", "*S-1-5-32-545:R")
print("std user (grant):", as_user(F))
drops()
time.sleep(25)
sh("icacls", F)
print("after more drops:", as_user(F))
print("--- netsh filename again")
sh("netsh", "advfirewall", "set", "allprofiles", "logging", "filename", F)
drops()
time.sleep(25)
sh("icacls", F)
print("after netsh reset:", as_user(F))
print("--- restart mpssvc")
sh("powershell", "-NoProfile", "-Command", "Restart-Service mpssvc -Force")
drops()
time.sleep(25)
sh("icacls", F)
print("after service restart:", as_user(F))
print("--- rollover with 1 KB size")
sh("netsh", "advfirewall", "set", "allprofiles", "logging", "maxfilesize", "1")
for _ in range(6):
    drops(5)
    time.sleep(8)
sh("cmd", "/c", "dir", D)
sh("icacls", F)
print("after rollover:", as_user(F))
