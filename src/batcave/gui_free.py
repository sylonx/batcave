"""GUI'ye bagimli olmayan gosterim yardimcilari (CLI ve testler için)."""

from __future__ import annotations

from batcave.models.firewall import FirewallRule


def rule_row_plain(rule: FirewallRule) -> list[str]:
    return [
        rule.id or "-", rule.name, rule.direction.value, rule.action.value, rule.protocol.value,
        f"yerel:{rule.local_ports or '*'}", f"uzak:{rule.remote_ports or '*'}",
        f"kaynak:{rule.source or '*'}", f"hedef:{rule.destination or '*'}",
        "etkin" if rule.enabled else "devre dışı", "batcave" if rule.managed else "sistem",
        rule.description,
    ]
