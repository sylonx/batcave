"""Tek kullanımlık CI tanısı: giden TCP 80 engel kuralı gerçekten engelliyor mu?"""
import json
import subprocess

from batcave import helper
from batcave.backends import windows_com as w
from batcave.backends import windows_task as t
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout


def probe(tag):
    for url in ("http://neverssl.com", "https://neverssl.com"):
        r = subprocess.run(["curl.exe", "-s", "-o", "NUL", "-w",
                            "%{http_code} %{remote_ip}:%{remote_port}", "--max-time", "8", url],
                           capture_output=True, text=True)
        print(f"{tag} {url}: rc={r.returncode} {r.stdout} {r.stderr.strip()}")


print(run(["netsh", "advfirewall", "show", "allprofiles", "state"]))
probe("ONCE")
rule = FirewallRule("http engel", Direction.OUTBOUND, Action.BLOCK, Protocol.TCP,
                    remote_ports="80", temporary=True)
print(json.dumps(helper.dispatch("windows.add_rule",
                                 {"rule": rule.to_dict(), "boot_hook": True}), ensure_ascii=False))
print(run(["powershell", "-NoProfile", "-Command",
           "Get-NetFirewallRule -Group Batcave | Format-List DisplayName,Enabled,Direction,"
           "Action,Profile,PrimaryStatus,Status; Get-NetFirewallRule -Group Batcave | "
           "Get-NetFirewallPortFilter | Format-List"]))
probe("SONRA")
with w.com_session() as (pol, _):
    print("removed", w.remove_all_managed(pol))
t.uninstall(t.scheduler_session())
probe("SILINDI")
