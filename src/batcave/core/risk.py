"""Uzak bağlantıyı veya sistem erişimini kesebilecek kuralların tespiti.

GUI, CLI ve geri yükleme onayı aynı kuralı kullanır (Phase 8/9).
"""

from __future__ import annotations

from batcave.core.errors import ValidationError
from batcave.core.validation import parse_address, parse_ports
from batcave.i18n import tr
from batcave.models.firewall import Action, Direction, FirewallRule
from batcave.models.firewall import Protocol as NetProtocol

#: Uzak erişim portları: ad ve kullandığı protokoller
REMOTE_ACCESS_PORTS: dict[int, tuple[str, frozenset[NetProtocol]]] = {
    22: ("SSH", frozenset({NetProtocol.TCP})),
    3389: ("RDP", frozenset({NetProtocol.TCP, NetProtocol.UDP})),
    5900: ("VNC", frozenset({NetProtocol.TCP})),
    5985: ("WinRM", frozenset({NetProtocol.TCP})),
    5986: ("WinRM", frozenset({NetProtocol.TCP})),
}


def _covers_all(address: str) -> bool:
    """Boş adres veya 0.0.0.0/0, ::/0 gibi tüm adresleri kapsayan ağ."""
    try:
        net = parse_address(address)
    except ValidationError:
        return False                          # biçim hatası formda ayrıca gösterilir
    return net is None or net.prefixlen == 0


def risk_warning(rule: FirewallRule) -> str:
    """Kural uzak bağlantıyı kesebilir mi? Kesebilirse kullanıcıya gösterilecek metin."""
    if rule.action is not Action.BLOCK or not rule.enabled:
        return ""
    no_ports = not rule.local_ports and not rule.remote_ports
    no_addr = _covers_all(rule.source) and _covers_all(rule.destination)
    if no_ports and no_addr and not rule.program_path:
        way = tr("gelen") if rule.direction is Direction.INBOUND else tr("giden")
        return tr("Bu kural TÜM {way} trafiği engeller. Uzak masaüstü/SSH bağlantınız ve internet "
                  "erişiminiz kesilebilir.", way=way)
    if rule.direction is Direction.INBOUND:
        try:
            ranges = parse_ports(rule.local_ports)
        except ValidationError:
            ranges = []                      # biçim hatası formda ayrıca gösterilir
        hits = [f"{name} ({p})" for p, (name, protos) in REMOTE_ACCESS_PORTS.items()
                if any(r.start <= p <= r.end for r in ranges)
                and (rule.protocol is NetProtocol.ANY or rule.protocol in protos)]
        if hits:
            return tr("Bu kural uzak erişim portunu engeller: {v0}. Bu makineye uzaktan "
                      "bağlıysanız bağlantınız kesilebilir.", v0=', '.join(hits))
    return ""
