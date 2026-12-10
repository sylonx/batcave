"""Tek kullanımlık CI tanı betiği: gerçek Windows'ta helper ile kural ekleme adımlarını izler.
Yalnızca GitHub'ın geçici Windows sanal makinesinde çalışır; sonunda eklediklerini siler."""
import json
import traceback

import pythoncom
import win32com.client

from batcave import helper
from batcave.backends import windows_com as w
from batcave.backends import windows_task as t
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol


def step(name, fn):
    try:
        r = fn()
        print(f"OK   {name}: {r!r}")
        return r
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL {name}: {exc!r}")
        traceback.print_exc()
        return None


rule = FirewallRule("http deneme test", Direction.OUTBOUND, Action.ALLOW, Protocol.TCP,
                    remote_ports="80", temporary=True)

print("== 1) property-by-property on a raw COM rule")
pythoncom.CoInitialize()
policy = win32com.client.Dispatch("HNetCfg.FwPolicy2")
r = win32com.client.Dispatch("HNetCfg.FWRule")
for prop, val in [("Name", w.managed_name("aaaaaaaaaaaa", rule.name, True)),
                  ("Description", ""), ("Grouping", "Batcave"), ("Direction", 2),
                  ("Action", 1), ("Protocol", 6), ("LocalPorts", "*"), ("RemotePorts", "80"),
                  ("LocalAddresses", "*"), ("RemoteAddresses", "*"), ("Profiles", 7),
                  ("Enabled", True)]:
    step(f"set {prop}={val!r}", lambda p=prop, v=val: setattr(r, p, v))
step("Rules.Add", lambda: policy.Rules.Add(r))
step("count managed", lambda: sum(1 for x in policy.Rules if w.managed_id(x)))
step("remove_all_managed", lambda: w.remove_all_managed(policy))
pythoncom.CoUninitialize()

print("== 2) helper dispatch windows.add_rule (permanent, no boot hook)")
res = helper.dispatch("windows.add_rule", {"rule": {**rule.to_dict(), "temporary": False}})
print(json.dumps(res, ensure_ascii=False, default=str))
print("== 3) helper dispatch windows.add_rule (temporary, boot hook)")
res = helper.dispatch("windows.add_rule", {"rule": rule.to_dict(), "boot_hook": True})
print(json.dumps(res, ensure_ascii=False, default=str))
print("== 4) listing")
with w.com_session() as (pol, _):
    print([x.name for x in w.list_rules(pol) if x.managed])
    print("removed", w.remove_all_managed(pol))
step("task uninstall", lambda: t.uninstall(t.scheduler_session()))
