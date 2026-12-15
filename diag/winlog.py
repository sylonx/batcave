import socket
import subprocess
import time

from batcave import helper
from batcave.backends import log_export, packet_log


def sh(*argv: str) -> None:
    print("$", " ".join(argv), flush=True)
    p = subprocess.run(argv, capture_output=True, text=True)
    print(p.stdout[-3000:], p.stderr[-1500:], "rc", p.returncode, flush=True)


print("before", packet_log.windows_log_settings())
print(helper._windows_install_log_export())
s = packet_log.windows_log_settings()
print("after", s, "installed", log_export.windows_installed(s.files))
sh("netsh", "advfirewall", "show", "allprofiles", "logging")
sh("netsh", "advfirewall", "firewall", "add", "rule", "name=bcvdiag", "dir=out", "action=block",
   "protocol=TCP", "remoteport=8080")
pos = None
for round_ in range(9):
    for _ in range(3):
        c = socket.socket()
        c.settimeout(2)
        try:
            c.connect(("1.1.1.1", 8080))
            print("connected?!")
        except OSError as exc:
            print("blocked", exc)
        c.close()
    time.sleep(10)
    f = log_export.windows_log_file()
    print("round", round_, "exists", f.exists(), f.stat().st_size if f.exists() else -1, flush=True)
    if f.exists():
        raw = f.read_bytes()
        runs = []
        i = 0
        while i < len(raw):
            if raw[i] == 0:
                j = i
                while j < len(raw) and raw[j] == 0:
                    j += 1
                runs.append((i, j))
                i = j
            else:
                i += 1
        print("NUL runs", runs, "len", len(raw))
        text, pos = log_export.read_new(f, pos)
        events = packet_log.parse_pfirewall(text.splitlines())
        print("new text", repr(text[-600:]))
        print("events", [(e.category, e.message, e.destination, e.port) for e in events][:5])
sh("icacls", str(log_export.windows_log_dir()))
sh("icacls", str(log_export.windows_log_file()))
sh("cmd", "/c", "dir", str(log_export.windows_log_dir()))

sh("net", "user", "bcvtest", "Bcv-Test-12345!", "/add")
ps = ("$p = ConvertTo-SecureString 'Bcv-Test-12345!' -AsPlainText -Force; "
      "$c = New-Object System.Management.Automation.PSCredential('bcvtest', $p); "
      "Start-Process -FilePath cmd.exe -ArgumentList '/c type C:\\ProgramData\\Batcave\\firewall-log\\pfirewall.log > C:\\Users\\Public\\out.txt 2>&1 & whoami >> C:\\Users\\Public\\out.txt' "
      "-Credential $c -Wait -WorkingDirectory C:\\Users\\Public")
sh("powershell", "-NoProfile", "-Command", ps)
sh("cmd", "/c", "type", "C:\\Users\\Public\\out.txt")
