"""nftables JSON yardimcilari (libnftables JSON semasi).

Tasarim ilkeleri:
* Batcave yalnızca kendi ``inet batcave`` tablosunu degistirir. Diğer tablolar
  sadece okunur.
* Komutlar metin olarak birlestirilmez; nft'ye JSON verilir (``nft -j -f -``)
  ve ``nft`` argv listesiyle, shell olmadan calistirilir.
* Her değişiklik tek bir nft islemi (transaction) olarak uygulanır: ya hepsi
  ya hicbiri. Güncelleme = aynı islemde eski kuralı sil + yenisini ekle.

Onemli nftables davranışı: farklı tablolardaki base zincirlerin her biri
paketi ayri ayri degerlendirir. Bir tablodaki ``drop`` kesindir, ancak bizim
tablomuzdaki ``accept`` başka bir tablonun ``drop`` kuralini geçersiz kilamaz.
Yani Batcave "izin ver" kuralı mevcut sistem engellerini aşamaz.
"""

from __future__ import annotations

import json
import subprocess  # noqa: S404 - argv listesiyle, shell olmadan
from collections.abc import Callable
from typing import Any

from batcave.core.errors import BatcaveError, RuleNotFoundError, ValidationError
from batcave.core.validation import parse_address, parse_ports, validate_rule
from batcave.i18n import tr
from batcave.models.firewall import (
    Action,
    Direction,
    FirewallRule,
    FirewallStatus,
    Protocol,
)

TABLE_FAMILY = "inet"
TABLE_NAME = "batcave"
CHAIN_FOR = {Direction.INBOUND: "input", Direction.OUTBOUND: "output"}
DIRECTION_FOR_HOOK = {"input": Direction.INBOUND, "output": Direction.OUTBOUND}
COMMENT_PREFIX = "batcave:"
#: Geçici kural işareti: "batcave:<id>:t:<ad>". Kural adı ':' içeremez, bu yüzden ayrım nettir.
TEMPORARY_FLAG = "t"
MAX_COMMENT_BYTES = 128
#: Kayıt (log) eşlikçi kuralı: "batcave-log:<id>". Ana kuraldan hemen önce gelir, karar
#: (accept/drop) içermez; yalnızca yeni bağlantıları hız sınırıyla kernel günlüğüne yazar.
LOG_COMMENT_PREFIX = "batcave-log:"
#: Kernel günlüğündeki önek: "BCV:<id>:<A|B> " (A = izin, B = engel)
LOG_PREFIX = "BCV:"
LOG_RATE_PER_SECOND = 10
LOG_BURST = 20
NFT_TIMEOUT_S = 30

NftItem = dict[str, Any]
Runner = Callable[..., "subprocess.CompletedProcess[str]"]


class NftError(BatcaveError):
    """nft komutu başarısız oldu."""


# ---- calistirma -----------------------------------------------------------------


class NftRunner:
    def __init__(self, nft_path: str, runner: Runner = subprocess.run) -> None:
        self._nft = nft_path
        self._run = runner

    @property
    def nft_path(self) -> str:
        return self._nft

    def _exec(self, args: list[str], stdin: str | None = None) -> str:
        try:
            proc = self._run(
                [self._nft, *args],
                input=stdin,
                capture_output=True,
                text=True,
                timeout=NFT_TIMEOUT_S,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise NftError(tr("nft {v0} zaman aşımına uğradı", v0=' '.join(args[:3]))) from exc
        except OSError as exc:
            raise NftError(tr("nft çalıştırılamadı: {exc}", exc=exc)) from exc
        if proc.returncode != 0:
            raise NftError(tr("nft {v0} başarısız: {v1}", v0=' '.join(args[:3]),
                              v1=proc.stderr.strip()[:500]))
        return str(proc.stdout)

    def version(self) -> str:
        return self._exec(["--version"]).strip()

    def list_ruleset(self) -> list[NftItem]:
        try:
            data = json.loads(self._exec(["-j", "list", "ruleset"]) or '{"nftables": []}')
        except json.JSONDecodeError as exc:
            raise NftError(tr("nft JSON çıktısı okunamadı: {msg}", msg=exc.msg)) from exc
        items = data.get("nftables", []) if isinstance(data, dict) else None
        if not isinstance(items, list):
            raise NftError(tr("nft JSON çıktısı beklenmeyen biçimde"))
        return items

    def list_ruleset_text(self) -> str:
        """``nft list ruleset`` metni (yedek için; ``nft -f`` ile geri yüklenebilir)."""
        return self._exec(["list", "ruleset"])

    def apply(self, commands: list[NftItem]) -> None:
        """Komutlari TEK işlem olarak uygular."""
        _assert_own_table_only(commands)
        self._exec(["-j", "-f", "-"], stdin=json.dumps({"nftables": commands}))


def _assert_own_table_only(commands: list[NftItem]) -> None:
    """Savunma katmani: Batcave tablosu disina yazan komut asla gonderilmez."""
    for cmd in commands:
        if len(cmd) != 1:
            raise NftError(tr("Geçersiz nft komutu"))
        verb, body = next(iter(cmd.items()))
        if verb not in {"add", "delete", "replace"} or not isinstance(body, dict) or len(body) != 1:
            raise NftError(tr("İzin verilmeyen nft komutu: {verb}", verb=verb))
        kind, obj = next(iter(body.items()))
        if kind not in {"table", "chain", "rule"}:
            raise NftError(tr("İzin verilmeyen nft nesnesi: {kind}", kind=kind))
        table = obj.get("name") if kind == "table" else obj.get("table")
        if obj.get("family") != TABLE_FAMILY or table != TABLE_NAME:
            raise NftError(tr("Batcave yalnızca kendi tablosunu değiştirebilir."))


# ---- kural -> nft JSON -------------------------------------------------------------


def _addr_match(field: str, value: str) -> NftItem | None:
    net = parse_address(value)
    if net is None:
        return None
    proto = "ip" if net.version == 4 else "ip6"
    right: Any
    if net.prefixlen == net.max_prefixlen:
        right = str(net.network_address)
    else:
        right = {"prefix": {"addr": str(net.network_address), "len": net.prefixlen}}
    return {"match": {"op": "==", "left": {"payload": {"protocol": proto, "field": field}},
                      "right": right}}


def _port_match(proto: str, field: str, value: str) -> NftItem | None:
    ports = parse_ports(value)
    if not ports:
        return None
    elems: list[Any] = [p.start if p.is_single else {"range": [p.start, p.end]} for p in ports]
    right: Any = elems[0] if len(elems) == 1 else {"set": elems}
    return {"match": {"op": "==", "left": {"payload": {"protocol": proto, "field": field}},
                      "right": right}}


def make_comment(rule_id: str, name: str, temporary: bool = False) -> str:
    if ":" in name:
        raise ValidationError(tr("Kural adı ':' içeremez."))
    flag = f"{TEMPORARY_FLAG}:" if temporary else ""
    comment = f"{COMMENT_PREFIX}{rule_id}:{flag}{name}"
    if len(comment.encode("utf-8")) > MAX_COMMENT_BYTES:
        raise ValidationError(tr("Kural adı nftables için çok uzun."))
    return comment


def rule_expr(rule: FirewallRule) -> list[NftItem]:
    """Doğrulanmış kuralı nft ifade listesine çevirir."""
    expr = _match_expr(rule)
    expr.append({"counter": None})
    expr.append({"accept": None} if rule.action is Action.ALLOW else {"drop": None})
    return expr


def log_prefix(rule_id: str, action: Action) -> str:
    return f"{LOG_PREFIX}{rule_id}:{'A' if action is Action.ALLOW else 'B'} "


def log_expr(rule: FirewallRule) -> list[NftItem]:
    """Eşlikçi kayıt kuralı: aynı eşleşmeler + yeni bağlantı + hız sınırı + log.

    Kararsızdır (accept/drop yok): paket değerlendirmesi ana kuralla aynen sürer.
    Hız sınırı burada güvenlidir; aşılırsa yalnızca kayıt atlanır, ana kural etkilenmez.
    """
    assert rule.id is not None
    expr = _match_expr(rule)
    expr.append({"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}})
    expr.append({"limit": {"rate": LOG_RATE_PER_SECOND, "per": "second",
                           "burst": LOG_BURST, "burst_unit": "packets"}})
    expr.append({"log": {"prefix": log_prefix(rule.id, rule.action), "level": "info"}})
    return expr


def _match_expr(rule: FirewallRule) -> list[NftItem]:
    if rule.program_path:
        raise ValidationError(tr("nftables uygulama (executable) bazlı filtrelemeyi desteklemez."))
    inbound = rule.direction is Direction.INBOUND
    expr: list[NftItem] = []
    for m in (_addr_match("saddr", rule.source), _addr_match("daddr", rule.destination)):
        if m:
            expr.append(m)

    if rule.protocol in (Protocol.TCP, Protocol.UDP):
        proto = rule.protocol.value
        local_field, remote_field = ("dport", "sport") if inbound else ("sport", "dport")
        port_matches = [
            m for m in (_port_match(proto, local_field, rule.local_ports),
                        _port_match(proto, remote_field, rule.remote_ports)) if m
        ]
        if port_matches:
            expr.extend(port_matches)  # tcp/udp port eslesmesi protokolu de icerir
        else:
            expr.append({"match": {"op": "==", "left": {"meta": {"key": "l4proto"}},
                                   "right": proto}})
    return expr


def setup_commands() -> list[NftItem]:
    """Tablo ve zincirleri olusturur ("add" var olani bozmaz). Varsayılan politika: accept."""
    cmds: list[NftItem] = [{"add": {"table": {"family": TABLE_FAMILY, "name": TABLE_NAME}}}]
    for hook in ("input", "output"):
        cmds.append({"add": {"chain": {
            "family": TABLE_FAMILY, "table": TABLE_NAME, "name": hook,
            "type": "filter", "hook": hook, "prio": 0, "policy": "accept",
        }}})
    return cmds


def add_rule_command(rule: FirewallRule) -> NftItem:
    assert rule.id is not None
    return {"add": {"rule": {
        "family": TABLE_FAMILY, "table": TABLE_NAME, "chain": CHAIN_FOR[rule.direction],
        "expr": rule_expr(rule), "comment": make_comment(rule.id, rule.name, rule.temporary),
    }}}


def rule_commands(rule: FirewallRule) -> list[NftItem]:
    """Kuralın tüm nft komutları: (varsa) kayıt eşlikçisi, sonra ana kural."""
    assert rule.id is not None
    cmds: list[NftItem] = []
    if rule.log:
        cmds.append({"add": {"rule": {
            "family": TABLE_FAMILY, "table": TABLE_NAME, "chain": CHAIN_FOR[rule.direction],
            "expr": log_expr(rule), "comment": f"{LOG_COMMENT_PREFIX}{rule.id}",
        }}})
    cmds.append(add_rule_command(rule))
    return cmds


def _log_companion_id(obj: NftItem) -> str | None:
    comment = obj.get("comment", "")
    if not _is_own(obj) or not isinstance(comment, str) \
            or not comment.startswith(LOG_COMMENT_PREFIX):
        return None
    return comment[len(LOG_COMMENT_PREFIX):] or None


def own_rules(items: list[NftItem]) -> list[FirewallRule]:
    """Batcave tablosundaki kurallar (kayıt eşlikçisi olanlarda ``log=True``)."""
    logged = {rid for i in items if "rule" in i
              if (rid := _log_companion_id(i["rule"])) is not None}
    out = []
    for item in items:
        obj = item.get("rule")
        rule = parse_own_rule(obj) if obj else None
        if rule is not None:
            rule.log = rule.id in logged
            out.append(rule)
    return out


def delete_rule_command(chain: str, handle: int) -> NftItem:
    return {"delete": {"rule": {
        "family": TABLE_FAMILY, "table": TABLE_NAME, "chain": chain, "handle": int(handle),
    }}}


def delete_table_command() -> NftItem:
    return {"delete": {"table": {"family": TABLE_FAMILY, "name": TABLE_NAME}}}


# ---- nft JSON -> model --------------------------------------------------------------


def _is_own(obj: NftItem) -> bool:
    return obj.get("family") == TABLE_FAMILY and obj.get("table") == TABLE_NAME


def _right_to_str(right: Any) -> str:
    if isinstance(right, list):
        return ",".join(_right_to_str(x) for x in right)
    if isinstance(right, dict):
        if "prefix" in right:
            p = right["prefix"]
            return f"{p['addr']}/{p['len']}"
        if "range" in right:
            a, b = right["range"]
            return f"{a}-{b}"
        if "set" in right:
            return ",".join(_right_to_str(x) for x in right["set"])
    return str(right)


def parse_own_rule(obj: NftItem) -> FirewallRule | None:
    """Batcave'in oluşturduğu kuralı geri okur. Taninmayan ifadede ``None`` doner."""
    comment = obj.get("comment", "")
    if not _is_own(obj) or not isinstance(comment, str) or not comment.startswith(COMMENT_PREFIX):
        return None
    rule_id, _, name = comment[len(COMMENT_PREFIX):].partition(":")
    flag, sep, rest = name.partition(":")
    temporary = bool(sep) and flag == TEMPORARY_FLAG
    if temporary:
        name = rest
    direction = DIRECTION_FOR_HOOK.get(obj.get("chain", ""))
    if direction is None:
        return None
    inbound = direction is Direction.INBOUND
    rule = FirewallRule(name=name, direction=direction, action=Action.ALLOW, id=rule_id,
                        managed=True, temporary=temporary,
                        extra={"handle": str(obj.get("handle", "")),
                               "chain": str(obj.get("chain"))})
    for e in obj.get("expr", []):
        if "accept" in e:
            rule.action = Action.ALLOW
        elif "drop" in e:
            rule.action = Action.BLOCK
        elif "match" in e:
            left, right = e["match"]["left"], e["match"]["right"]
            if "meta" in left and left["meta"].get("key") == "l4proto":
                rule.protocol = Protocol(right)
            elif "payload" in left:
                proto, field = left["payload"]["protocol"], left["payload"]["field"]
                value = _right_to_str(right)
                if proto in ("ip", "ip6"):
                    if field == "saddr":
                        rule.source = value
                    else:
                        rule.destination = value
                elif proto in ("tcp", "udp"):
                    rule.protocol = Protocol(proto)
                    is_local = (field == "dport") == inbound
                    if is_local:
                        rule.local_ports = value
                    else:
                        rule.remote_ports = value
    return rule


def describe_expr(expr: list[NftItem]) -> str:
    """Sistem kuralları için kısa, insan okunur özet (yalnızca gosterim)."""
    parts: list[str] = []
    for e in expr:
        if "match" in e:
            m = e["match"]
            left = m["left"]
            if "payload" in left:
                lt = f"{left['payload'].get('protocol', '')} {left['payload'].get('field', '')}"
            elif "meta" in left:
                lt = f"meta {left['meta'].get('key', '')}"
            elif "ct" in left:
                lt = f"ct {left['ct'].get('key', '')}"
            else:
                lt = next(iter(left), "?")
            op = "" if m.get("op") in ("==", "in") else f"{m.get('op')} "
            parts.append(f"{lt} {op}{_right_to_str(m['right'])}".strip())
        elif "counter" in e:
            continue
        elif isinstance(e.get("xt"), dict):
            parts.append(f"iptables {e['xt'].get('type', '')} {e['xt'].get('name', '')}".strip())
        else:
            key = next(iter(e), "?")
            val = e[key]
            parts.append(f"{key} {val['target']}" if isinstance(val, dict) and "target" in val
                         else key)
    return " ".join(parts)


#: Sistem kurallarındaki karar ifadeleri (görüntüleme metni).
_VERDICT_TEXT = {"return": tr("Geri dön"), "masquerade": tr("NAT (maskeleme)"),
                 "snat": tr("Kaynak NAT"), "dnat": tr("Hedef NAT"),
                 "redirect": tr("Yönlendir (NAT)"), "queue": tr("Kuyruğa al"),
                 "log": tr("Yalnızca kayıt"), "continue": tr("Devam et")}
_XT_TARGET_TEXT = {"MASQUERADE": tr("NAT (maskeleme)"), "SNAT": tr("Kaynak NAT"),
                   "DNAT": tr("Hedef NAT"), "REDIRECT": tr("Yönlendir (NAT)"),
                   "LOG": tr("Yalnızca kayıt"), "MARK": tr("İşaretle"),
                   "CONNMARK": tr("İşaretle"), "TCPMSS": tr("MSS ayarla")}
_L4 = ("tcp", "udp", "sctp", "dccp", "icmp", "icmpv6", "ipv6-icmp", "udplite", "gre", "esp")


def _verdict(expr: list[NftItem]) -> tuple[Action, str]:
    """Karar ve (``Action.OTHER`` için) okunur açıklama."""
    text = ""
    for e in expr:
        if "accept" in e:
            return Action.ALLOW, ""
        if "drop" in e or "reject" in e:
            return Action.BLOCK, ""
        for key in ("jump", "goto"):
            if key in e and isinstance(e[key], dict):
                return Action.OTHER, tr("Zincir: {target}", target=e[key].get("target", "?"))
        xt = e.get("xt")
        if isinstance(xt, dict) and xt.get("type") == "target":
            # iptables-nft uyumluluk hedefleri (ör. Docker): {"xt": {"type": "target", ...}}
            name = str(xt.get("name", "")).upper()
            if name == "REJECT":
                return Action.BLOCK, ""
            text = _XT_TARGET_TEXT.get(name, tr("iptables hedefi: {name}", name=name))
        for key, value in _VERDICT_TEXT.items():
            if key in e and (not text or key != "log"):
                text = value
    return Action.OTHER, text or tr("Yalnızca sayar")


def _proto_name(value: Any) -> str:
    if isinstance(value, list | dict):
        return _right_to_str(value)
    return str(value)


def _system_details(expr: list[NftItem], direction: Direction) -> dict[str, str]:
    """Sistem kuralının eşleşmelerini tablo sütunlarına çevirir (yalnızca görüntüleme).

    Desteklenmeyen ifadeler atlanır; tam ifade ``describe_expr`` ile ayrıntıda gösterilir."""
    out: dict[str, str] = {}
    for e in expr:
        m = e.get("match")
        if not isinstance(m, dict):
            continue
        left, right = m.get("left", {}), m.get("right")
        negated = m.get("op") == "!="
        neg = "!= " if negated else ""
        if not isinstance(left, dict):
            continue
        value = _right_to_str(right) + (tr(" hariç") if negated else "")
        if "meta" in left:
            key = left["meta"].get("key")
            if key == "l4proto":
                out["protocol"] = neg + _proto_name(right)
            elif key in ("iifname", "iif"):
                out["in_iface"] = value
            elif key in ("oifname", "oif"):
                out["out_iface"] = value
        elif "payload" in left:
            proto = left["payload"].get("protocol")
            field = left["payload"].get("field")
            if proto in ("ip", "ip6"):
                if field == "saddr":
                    out["source"] = value
                elif field == "daddr":
                    out["destination"] = value
                elif field in ("protocol", "nexthdr"):
                    out["protocol"] = neg + _proto_name(right)
            elif proto in _L4:
                out.setdefault("protocol", proto)
                if field in ("sport", "dport"):
                    out[field] = value
    inbound = direction is Direction.INBOUND
    if "dport" in out:
        out["local_ports" if inbound else "remote_ports"] = out.pop("dport")
    if "sport" in out:
        out["remote_ports" if inbound else "local_ports"] = out.pop("sport")
    return out


def _chain_hooks(items: list[NftItem]) -> dict[tuple[str, str, str], str]:
    """Base zincirlerin hook'u; jump/goto ile ulaşılan zincirler bu hook'u devralır.

    Birden çok hook'tan ulaşılan zincir ``"multi"`` olur."""
    hooks: dict[tuple[str, str, str], str] = {}
    edges: dict[tuple[str, str, str], set[tuple[str, str, str]]] = {}
    for item in items:
        c = item.get("chain")
        if isinstance(c, dict) and "hook" in c:
            hooks[(c["family"], c["table"], c["name"])] = c["hook"]
        r = item.get("rule")
        if isinstance(r, dict):
            fam, table = str(r.get("family")), str(r.get("table"))
            src = (fam, table, str(r.get("chain")))
            for e in r.get("expr", []):
                for key in ("jump", "goto"):
                    if key in e and isinstance(e[key], dict):
                        edges.setdefault(src, set()).add((fam, table, str(e[key].get("target"))))
    queue = list(hooks)
    while queue:
        node = queue.pop()
        for nxt in edges.get(node, ()):
            hook = hooks[node]
            current = hooks.get(nxt)
            if current is None:
                hooks[nxt] = hook
                queue.append(nxt)
            elif current not in (hook, "multi"):
                hooks[nxt] = "multi"
                queue.append(nxt)
    return hooks


def parse_ruleset(items: list[NftItem]) -> tuple[FirewallStatus, list[FirewallRule]]:
    """Tüm ruleset'i durum + kural listesine cevirir (salt-okunur)."""
    tables: list[str] = []
    chain_hooks: dict[tuple[str, str, str], str] = {}
    base_chains: list[str] = []
    rules: list[FirewallRule] = []
    for item in items:
        if "table" in item:
            t = item["table"]
            tables.append(f"{t['family']} {t['name']}")
        elif "chain" in item:
            c = item["chain"]
            if "hook" in c:
                chain_hooks[(c["family"], c["table"], c["name"])] = c["hook"]
                base_chains.append(
                    tr("{v0} {v1}/{v2} (hook {v3}, policy {v4})", v0=c['family'], v1=c['table'],
                       v2=c['name'], v3=c['hook'], v4=c.get('policy', 'accept'))
                )
    all_hooks = _chain_hooks(items)
    logged = {rid for i in items if "rule" in i
              if (rid := _log_companion_id(i["rule"])) is not None}
    for item in items:
        if "rule" not in item:
            continue
        r = item["rule"]
        if _log_companion_id(r) is not None:
            continue                      # ana kuralın parçası olarak gösterilir
        own = parse_own_rule(r)
        if own is not None:
            own.log = own.id in logged
            rules.append(own)
            continue
        hook = all_hooks.get((str(r.get("family")), str(r.get("table")), str(r.get("chain"))), "")
        expr = r.get("expr", [])
        direction = DIRECTION_FOR_HOOK.get(hook, Direction.OTHER)
        action, verdict = _verdict(expr)
        d = _system_details(expr, direction)
        proto = d.pop("protocol", "")
        protocol = {"tcp": Protocol.TCP, "udp": Protocol.UDP}.get(proto, Protocol.OTHER)
        if not proto:
            protocol = Protocol.ANY
        extra = {"handle": str(r.get("handle", "")), "hook": hook,
                 "comment": str(r.get("comment", ""))}
        if verdict:
            extra["verdict_text"] = verdict
        if protocol is Protocol.OTHER:
            extra["protocol_text"] = proto.upper()
        for key in ("in_iface", "out_iface"):
            if key in d:
                extra[key] = d.pop(key)
        rules.append(FirewallRule(
            name=f"{r.get('family')} {r.get('table')}/{r.get('chain')} #{r.get('handle')}",
            direction=direction, action=action, protocol=protocol,
            local_ports=d.get("local_ports", ""), remote_ports=d.get("remote_ports", ""),
            source=d.get("source", ""), destination=d.get("destination", ""),
            description=describe_expr(expr), managed=False, extra=extra,
        ))
    own_present = f"{TABLE_FAMILY} {TABLE_NAME}" in tables
    managed = sum(1 for r in rules if r.managed)
    status = FirewallStatus(
        active=bool(base_chains),
        summary=(tr("{v0} tablo, {v1} base zincir, {v2} kural", v0=len(tables), v1=len(base_chains),
                    v2=len(rules))
                 if tables else tr("nftables ruleset boş (filtreleme yok)")),
        details={
            "tables": ", ".join(tables) or "-",
            "base_chains": "; ".join(base_chains) or "-",
            "batcave_table": "var" if own_present else "yok",
        },
        managed_rule_count=managed,
        total_rule_count=len(rules),
    )
    return status, rules


def find_own_rule(items: list[NftItem], rule_id: str) -> tuple[str, int]:
    for item in items:
        r = item.get("rule")
        if r and _is_own(r) and str(r.get("comment", "")).startswith(
            f"{COMMENT_PREFIX}{rule_id}:"
        ):
            return str(r["chain"]), int(r["handle"])
    raise RuleNotFoundError(tr("Batcave kuralı bulunamadı: {rule_id}", rule_id=rule_id))


def own_rule_handles(items: list[NftItem], rule_id: str) -> list[tuple[str, int]]:
    """Ana kural + (varsa) kayıt eşlikçisi. Ana kural yoksa ``RuleNotFoundError``."""
    handles = [find_own_rule(items, rule_id)]
    for item in items:
        r = item.get("rule")
        if r and _log_companion_id(r) == rule_id:
            handles.append((str(r["chain"]), int(r["handle"])))
    return handles


# ---- yuksek seviye islemler (yetkili surecte calisir) -------------------------------


def add_rule(nft: NftRunner, rule: FirewallRule, rule_id: str) -> str:
    rule = validate_rule(rule)
    if not rule.enabled:
        raise ValidationError(
            tr("nftables'ta devre dışı kural kavramı yok; devre dışı kural yalnızca Batcave'de "
            "saklanır.")
        )
    rule.id = rule_id
    items = nft.list_ruleset()
    try:
        find_own_rule(items, rule_id)
    except RuleNotFoundError:
        pass
    else:
        raise ValidationError(tr("Kimlik zaten kullanılıyor: {rule_id}", rule_id=rule_id))
    nft.apply([*setup_commands(), *rule_commands(rule)])
    return rule_id


def update_rule(nft: NftRunner, rule_id: str, rule: FirewallRule) -> None:
    rule = validate_rule(rule)
    if not rule.enabled:
        raise ValidationError(
            tr("nftables'ta devre dışı kural kavramı yok; kural firewall'dan kaldırılır."))
    rule.id = rule_id
    handles = own_rule_handles(nft.list_ruleset(), rule_id)
    # Tek işlem: eski kural (ve kayıt eşlikçisi) silinir, yenisi eklenir.
    # Hata olursa hiçbiri uygulanmaz.
    nft.apply([*(delete_rule_command(c, h) for c, h in handles), *rule_commands(rule)])


def remove_rule(nft: NftRunner, rule_id: str) -> None:
    handles = own_rule_handles(nft.list_ruleset(), rule_id)
    nft.apply([delete_rule_command(c, h) for c, h in handles])


MAX_REPLACE_RULES = 500


def replace_own_rules(nft: NftRunner, rules: list[FirewallRule]) -> int:
    """Batcave tablosundaki TÜM kuralları verilen listeyle değiştirir (geri yükleme).

    Tek nft işlemidir: herhangi bir komut başarısız olursa hiçbir şey değişmez (rollback
    nftables tarafından yapılır). Diğer tablolara dokunulmaz."""
    if len(rules) > MAX_REPLACE_RULES:
        raise ValidationError(tr("En fazla {MAX_REPLACE_RULES} kural geri yüklenebilir.",
                                 MAX_REPLACE_RULES=MAX_REPLACE_RULES))
    seen: set[str] = set()
    prepared: list[FirewallRule] = []
    for rule in rules:
        rid = rule.id
        if not rid or rid in seen:
            raise ValidationError(tr("Geri yüklenecek kuralların kimlikleri benzersiz olmalı."))
        seen.add(rid)
        checked = validate_rule(rule)
        if not checked.enabled:
            raise ValidationError(tr("nftables'a yalnızca etkin kurallar yazılır."))
        checked.id = rid
        prepared.append(checked)
    items = nft.list_ruleset()
    deletes = [delete_rule_command(str(r["chain"]), int(r["handle"]))
               for i in items if isinstance(r := i.get("rule"), dict) and _is_own(r)]
    commands = [*setup_commands(), *deletes]
    for rule in prepared:
        commands.extend(rule_commands(rule))
    nft.apply(commands)
    return len(prepared)


def remove_own_table(nft: NftRunner) -> bool:
    items = nft.list_ruleset()
    present = any(
        "table" in i and i["table"].get("family") == TABLE_FAMILY
        and i["table"].get("name") == TABLE_NAME for i in items
    )
    if present:
        nft.apply([delete_table_command()])
    return present


