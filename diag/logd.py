import json
import socket
import subprocess
import time

import os

from batcave.backends import log_export, nft, packet_log
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol


def sh(*argv: str) -> None:
    print("$", " ".join(argv), flush=True)
    p = subprocess.run(argv, capture_output=True, text=True)
    print(p.stdout[-4000:], p.stderr[-2000:], "rc", p.returncode, flush=True)


ssh = FirewallRule("ssh", Direction.INBOUND, Action.BLOCK, Protocol.TCP, local_ports="2222",
                   log=True, id="aaaa1111aaaa")
http = FirewallRule("http", Direction.OUTBOUND, Action.BLOCK, Protocol.TCP, remote_ports="8080",
                    log=True, id="bbbb2222bbbb")
cmds = nft.setup_commands()
for r in (ssh, http):
    cmds += nft.rule_commands(r)
p = subprocess.run(["nft", "-j", "-f", "-"], input=json.dumps({"nftables": cmds}),
                   capture_output=True, text=True)
print("nft rc", p.returncode, p.stderr)
sh("nft", "list", "table", "inet", "batcave")
old = log_export.linux_unit_text(log_export.journalctl_path())
os.makedirs("/etc/systemd/system", exist_ok=True)
open("/etc/systemd/system/batcave-logd.service", "w").write(old)
sh("systemctl", "daemon-reload")
sh("systemctl", "enable", "--now", "batcave-logd.service")
time.sleep(2)
sh("systemctl", "is-active", "batcave-logd.service")
print("--- postinst onarimi")
sh("sh", "packaging/linux/debian/postinst", "configure")
time.sleep(3)
sh("systemctl", "is-active", "batcave-logd.service")
print("--- uygulamadan yeniden kurulum")
log_export.linux_install()
time.sleep(3)
sh("systemctl", "status", "--no-pager", "batcave-logd.service")
sh("ls", "-la", "/var/log/batcave")
for port in (2222, 8080):
    for _ in range(3):
        s = socket.socket()
        s.settimeout(1)
        try:
            s.connect(("127.0.0.1", port))
        except OSError as exc:
            print(port, exc)
        s.close()
time.sleep(3)
sh("journalctl", "-k", "--no-pager", "--grep=BCV:")
sh("journalctl", "-u", "batcave-logd", "--no-pager")
sh("systemctl", "status", "--no-pager", "batcave-logd.service")
sh("ls", "-la", "/var/log/batcave")
text = open(log_export.LINUX_LOG_FILE).read() if log_export.LINUX_LOG_FILE.exists() else ""
print("FILE", repr(text[:1500]))
entries = packet_log.parse_journal_json(text)
print("entries", len(entries))
for e in entries:
    ev = packet_log.parse_nft_log(e, {})
    print("EVENT", ev and (ev.category, ev.message, ev.source, ev.destination, ev.port, ev.protocol))

from datetime import datetime
from batcave.services.connection_log import ConnectionLogImporter
print("app readable", log_export.linux_readable())
print("events", [packet_log.parse_nft_log(e, {"aaaa1111aaaa": "SSH", "bbbb2222bbbb": "HTTP"}) for e in entries][:2])
