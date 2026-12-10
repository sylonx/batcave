"""GUI'ye bagimli olmayan gosterim yardimcilari (CLI ve testler için)."""

from __future__ import annotations

from batcave.i18n import tr
from batcave.models.firewall import FirewallRule


def rule_row_plain(rule: FirewallRule) -> list[str]:
    return [
        rule.id or "-", rule.name, rule.direction.value, rule.action.value, rule.protocol.value,
        tr("yerel:{v}", v=rule.local_ports or "*"), tr("uzak:{v}", v=rule.remote_ports or "*"),
        tr("kaynak:{v}", v=rule.source or "*"), tr("hedef:{v}", v=rule.destination or "*"),
        tr("etkin") if rule.enabled else tr("devre dışı"),
        "batcave" if rule.managed else tr("sistem"),
        rule.description,
    ]
