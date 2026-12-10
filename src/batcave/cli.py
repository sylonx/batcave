"""Komut satırı aracı: kuralları GUI olmadan yönetmek için.

Ornekler:
    batcave-cli status
    batcave-cli list --own
    batcave-cli add --name "SSH engelle" --direction inbound --action block \\
        --protocol tcp --local-ports 22 --source 203.0.113.0/24
    batcave-cli update <id> --name ... (add ile aynı secenekler)
    batcave-cli remove <id>
    batcave-cli remove-all

Değişiklik yapan her komut onay ister (``--yes`` ile atlanabilir). Riskli kurallarda
(SSH/RDP veya tüm trafiği engelleme) GUI ile aynı uyarı gösterilir. Yetki gerekirse
pkexec/UAC istemi açılır. GUI ile aynı veritabanı kullanılır (kural geçmişi ve açıklamalar).
"""

from __future__ import annotations

import argparse
import sys

from batcave.core.errors import BatcaveError
from batcave.core.platform_info import detect_platform, require_supported
from batcave.core.risk import risk_warning
from batcave.gui_free import rule_row_plain
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol


def _rule_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--name", required=True)
    p.add_argument("--direction", required=True, choices=["inbound", "outbound"])
    p.add_argument("--action", required=True, choices=["allow", "block"])
    p.add_argument("--protocol", default="any", choices=["tcp", "udp", "any"])
    p.add_argument("--local-ports", default="")
    p.add_argument("--remote-ports", default="")
    p.add_argument("--source", default="")
    p.add_argument("--destination", default="")
    p.add_argument("--program", default="", help="Yalnızca Windows")
    p.add_argument("--description", default="")
    p.add_argument("--disabled", action="store_true",
                   help="Devre dışı oluştur (Linux'ta yalnızca Batcave kaydında saklanır)")
    p.add_argument("--temporary", action="store_true",
                   help="Geçici kural: yeniden başlatmada silinir")
    p.add_argument("--log", action="store_true",
                   help="Eşleşen yeni bağlantıları kaydet (yalnızca Linux)")


def _rule_from(ns: argparse.Namespace) -> FirewallRule:
    return FirewallRule(
        name=ns.name, direction=Direction(ns.direction), action=Action(ns.action),
        protocol=Protocol(ns.protocol), local_ports=ns.local_ports,
        remote_ports=ns.remote_ports, source=ns.source, destination=ns.destination,
        program_path=ns.program, description=ns.description, enabled=not ns.disabled,
        temporary=ns.temporary, log=ns.log,
    )


def _confirm(question: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    answer = input(f"{question} [e/H]: ").strip().lower()
    return answer in {"e", "evet", "y", "yes"}


def _warn_risky(rule: FirewallRule) -> None:
    warning = risk_warning(rule)
    if warning:
        print(f"UYARI: {warning}", file=sys.stderr)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="batcave-cli", description="Batcave backend aracı")
    parser.add_argument("--yes", action="store_true", help="Onay sorma")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    ls = sub.add_parser("list")
    ls.add_argument("--own", action="store_true", help="Yalnızca Batcave kuralları")
    _rule_args(sub.add_parser("add"))
    up = sub.add_parser("update")
    up.add_argument("id")
    _rule_args(up)
    rm = sub.add_parser("remove")
    rm.add_argument("id")
    sub.add_parser("remove-all")
    return parser


def _utf8_console() -> None:
    """Windows'ta yönlendirilmiş çıktı cp1252 olur ve Türkçe harfler çökertir; UTF-8 yaz."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None and (stream.encoding or "").lower() not in ("utf-8", "utf8"):
            reconfigure(encoding="utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    from batcave.app import build_manager, open_rule_store

    _utf8_console()
    ns = build_parser().parse_args(argv)
    info = detect_platform()
    try:
        require_supported(info)
        mgr = build_manager(info, open_rule_store(info))
        if ns.cmd == "status":
            st = mgr.backend.get_status()
            print(f"Aktif: {'evet' if st.active else 'hayır'}\n{st.summary}")
            for p in st.profiles:
                print(f"  {p.name}: {'açık' if p.enabled else 'KAPALI'}"
                      f"{' (aktif)' if p.active else ''}")
            for k, v in st.details.items():
                print(f"  {k}: {v}")
        elif ns.cmd == "list":
            for r in mgr.rules.list_rules(managed_only=ns.own):
                print(" | ".join(rule_row_plain(r)))
        elif ns.cmd in ("add", "update"):
            rule = _rule_from(ns)
            _warn_risky(rule)
            if not _confirm(f"Kural {'eklensin' if ns.cmd == 'add' else 'güncellensin'}?",
                            ns.yes):
                return 1
            if ns.cmd == "add":
                result = mgr.rules.add(rule)
                print(result.id)
            else:
                result = mgr.rules.update(ns.id, rule)
            if result.boot_hook_failed:
                print(f"UYARI: kural uygulandı ama açılış adımı başarısız: "
                      f"{result.boot_hook_error}", file=sys.stderr)
        elif ns.cmd == "remove":
            if not _confirm(f"Kural {ns.id} silinsin?", ns.yes):
                return 1
            mgr.rules.remove(ns.id)
        elif ns.cmd == "remove-all":
            if not _confirm("Batcave'in oluşturduğu TÜM kurallar silinsin?", ns.yes):
                return 1
            print(mgr.rules.remove_all_managed())
    except BatcaveError as exc:
        print(f"Hata: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
