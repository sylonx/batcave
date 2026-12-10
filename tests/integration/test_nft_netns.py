"""GERÇEK nft ile entegrasyon testi - yalnızca izole ağ namespace'inde.

Ana sistemin firewall'una dokunmamak için bu testler yalnızca şu şekilde çalışır:

    sudo unshare --net env BATCAVE_NETNS_TEST=1 .venv/bin/pytest tests/integration

``unshare --net`` yeni ve boş bir ağ namespace'i acar; yapilan her değişiklik
süreç bitince yok olur. Ortam degiskeni yoksa veya ruleset boş degilse
(yani gerçek bir namespace'teysek) testler atlanir.
"""

import os
import subprocess
from collections.abc import Iterator

import pytest

from batcave.backends import nft
from batcave.backends.linux import find_nft
from batcave.core.errors import ValidationError
from batcave.models.firewall import Action, Direction, FirewallRule, Protocol


def _guard() -> nft.NftRunner:
    if os.environ.get("BATCAVE_NETNS_TEST") != "1":
        pytest.skip("Yalnızca 'unshare --net' içinde BATCAVE_NETNS_TEST=1 ile çalışır")
    path = find_nft()
    if path is None or os.geteuid() != 0:
        pytest.skip("nft ve root gerekli")
    runner = nft.NftRunner(path)
    if any("table" in i for i in runner.list_ruleset()):
        pytest.skip("Ruleset boş değil: izole namespace'te değiliz, güvenlik için atlandı")
    return runner


@pytest.fixture
def runner() -> Iterator[nft.NftRunner]:
    r = _guard()
    yield r
    nft.remove_own_table(r)


def test_full_lifecycle(runner: nft.NftRunner) -> None:
    # Baska bir "sistem" tablosu olustur; Batcave buna dokunmamali.
    subprocess.run([find_nft(), "add", "table", "ip", "system_fw"], check=True)
    subprocess.run([find_nft(), "add", "chain", "ip", "system_fw", "in",
                    "{ type filter hook input priority 0; policy accept; }"], check=True)
    subprocess.run([find_nft(), "add", "rule", "ip", "system_fw", "in", "tcp", "dport", "25",
                    "drop"], check=True)

    a = nft.add_rule(runner, FirewallRule("SSH", Direction.INBOUND, Action.BLOCK, Protocol.TCP,
                                          local_ports="22,1000-2000", source="10.0.0.0/8"),
                     "aaaaaaaaaaaa")
    nft.add_rule(runner, FirewallRule("DNS6", Direction.OUTBOUND, Action.ALLOW, Protocol.UDP,
                                      remote_ports="53", destination="2001:db8::/32"),
                 "bbbbbbbbbbbb")
    status, rules = nft.parse_ruleset(runner.list_ruleset())
    own = {r.id: r for r in rules if r.managed}
    assert set(own) == {"aaaaaaaaaaaa", "bbbbbbbbbbbb"}
    assert own[a].local_ports == "22,1000-2000" and own[a].source == "10.0.0.0/8"
    assert own["bbbbbbbbbbbb"].destination == "2001:db8::/32"
    assert status.managed_rule_count == 2 and status.total_rule_count == 3

    # Guncelleme yon degistirebilir (tek islemde sil + ekle)
    nft.update_rule(runner, a, FirewallRule("SSH out", Direction.OUTBOUND, Action.ALLOW,
                                            Protocol.TCP, remote_ports="22"))
    own = {r.id: r for r in nft.parse_ruleset(runner.list_ruleset())[1] if r.managed}
    assert own[a].direction is Direction.OUTBOUND and own[a].name == "SSH out"

    nft.remove_rule(runner, "bbbbbbbbbbbb")
    with pytest.raises(ValidationError):
        nft.remove_rule(runner, "bbbbbbbbbbbb")

    assert nft.remove_own_table(runner) is True
    status, rules = nft.parse_ruleset(runner.list_ruleset())
    # Sistem tablosu ve kurali yerinde, Batcave tablosu yok
    assert status.details["tables"] == "ip system_fw"
    assert len(rules) == 1 and not rules[0].managed and rules[0].action is Action.BLOCK
    subprocess.run([find_nft(), "delete", "table", "ip", "system_fw"], check=True)


def test_failed_transaction_changes_nothing(runner: nft.NftRunner) -> None:
    nft.add_rule(runner, FirewallRule("A", Direction.INBOUND, Action.BLOCK), "cccccccccccc")
    before = runner.list_ruleset()
    bad = nft.delete_rule_command("input", 99999)  # olmayan handle -> islem basarisiz
    good = nft.add_rule_command(FirewallRule("B", Direction.INBOUND, Action.BLOCK,
                                             id="dddddddddddd"))
    with pytest.raises(nft.NftError):
        runner.apply([good, bad])
    assert runner.list_ruleset() == before


def test_disable_and_reenable_with_same_id(runner: nft.NftRunner) -> None:
    """Phase 3: Linux'ta devre dışı bırakma = kuralı gerçekten kaldırma; aynı kimlikle geri."""
    from batcave.core.errors import RuleNotFoundError

    rule = FirewallRule("Geçici engel", Direction.INBOUND, Action.BLOCK, Protocol.TCP,
                        local_ports="8080", source="198.51.100.0/24")
    nft.add_rule(runner, rule, "eeeeeeeeeeee")
    with pytest.raises(ValidationError, match="kullanılıyor"):
        nft.add_rule(runner, rule, "eeeeeeeeeeee")
    nft.remove_rule(runner, "eeeeeeeeeeee")
    with pytest.raises(RuleNotFoundError):
        nft.remove_rule(runner, "eeeeeeeeeeee")
    nft.add_rule(runner, rule, "eeeeeeeeeeee")
    own = [r for r in nft.parse_ruleset(runner.list_ruleset())[1] if r.managed]
    assert [(r.id, r.name, r.local_ports) for r in own] == [
        ("eeeeeeeeeeee", "Geçici engel", "8080")]


def test_boot_restore_document_with_real_nft(runner: nft.NftRunner, tmp_path: object) -> None:
    """Phase 3: açılış dosyası gerçek nft ile yüklenir; yalnızca kalıcı kurallar geri gelir,
    başka tablolara dokunulmaz ve tablo zaten varken de çalışır."""
    import json

    from batcave.backends import linux_boot

    subprocess.run([find_nft(), "add", "table", "ip", "system_fw"], check=True)
    nft.add_rule(runner, FirewallRule("Kalıcı", Direction.INBOUND, Action.BLOCK, Protocol.TCP,
                                      local_ports="22"), "aaaaaaaaaaaa")
    nft.add_rule(runner, FirewallRule("Geçici", Direction.OUTBOUND, Action.BLOCK,
                                      temporary=True), "bbbbbbbbbbbb")
    doc = linux_boot.restore_document(runner.list_ruleset())
    path = tmp_path / "permanent-rules.json"  # type: ignore[operator]
    path.write_text(json.dumps(doc), encoding="utf-8")

    # 1) tablo varken (servis tekrar çalışırsa): tablo yalnızca kalıcı kurallarla yenilenir
    subprocess.run([find_nft(), "-j", "-f", str(path)], check=True)
    own = [r for r in nft.parse_ruleset(runner.list_ruleset())[1] if r.managed]
    assert [(r.id, r.temporary) for r in own] == [("aaaaaaaaaaaa", False)]
    # 2) yeniden başlatma benzetimi: tablo yokken
    nft.remove_own_table(runner)
    subprocess.run([find_nft(), "-j", "-f", str(path)], check=True)
    status, rules = nft.parse_ruleset(runner.list_ruleset())
    assert [r.name for r in rules if r.managed] == ["Kalıcı"]
    assert "ip system_fw" in status.details["tables"]      # sistem tablosu yerinde
    subprocess.run([find_nft(), "delete", "table", "ip", "system_fw"], check=True)


def test_logged_rule_companion_lifecycle(runner: nft.NftRunner) -> None:
    """Kayıtlı kural: eşlikçi log kuralı eklenir, güncellemede ve silmede birlikte gider."""
    rule = FirewallRule("Kayitli", Direction.INBOUND, Action.BLOCK, Protocol.TCP,
                        local_ports="2222", log=True)
    nft.add_rule(runner, rule, "0123456789ab")
    items = runner.list_ruleset()
    assert [(r.name, r.log) for r in nft.own_rules(items)] == [("Kayitli", True)]
    assert len(nft.own_rule_handles(items, "0123456789ab")) == 2
    _, listed = nft.parse_ruleset(items)
    assert [(r.name, r.managed, r.log) for r in listed] == [("Kayitli", True, True)]
    text = subprocess.run([runner.nft_path, "list", "table", "inet", "batcave"],
                          capture_output=True, text=True, check=True).stdout
    assert 'log prefix "BCV:0123456789ab:B "' in text and "limit rate 10/second" in text
    rule.log = False
    nft.update_rule(runner, "0123456789ab", rule)
    assert len(nft.own_rule_handles(runner.list_ruleset(), "0123456789ab")) == 1
    rule.log = True
    nft.update_rule(runner, "0123456789ab", rule)
    nft.remove_rule(runner, "0123456789ab")
    assert not [i for i in runner.list_ruleset() if "rule" in i]


def test_replace_own_rules_atomic_and_backup_restorable(runner: nft.NftRunner,
                                                       tmp_path: "os.PathLike[str]") -> None:
    """Phase 8: toplu değiştirme tek işlem; hatalı listede hiçbir şey değişmez.
    Tam yedek 'nft -f' ile gerçekten geri yüklenebilir."""
    from pathlib import Path

    from batcave.backends import system_backup as sb

    subprocess.run([find_nft(), "add", "table", "ip", "system_fw"], check=True)
    subprocess.run([find_nft(), "add", "chain", "ip", "system_fw", "in",
                    "{ type filter hook input priority 0; policy accept; }"], check=True)
    subprocess.run([find_nft(), "add", "rule", "ip", "system_fw", "in", "tcp", "dport", "25",
                    "drop"], check=True)
    nft.add_rule(runner, FirewallRule("Eski", Direction.INBOUND, Action.BLOCK), "aaaaaaaaaaaa")
    backup = sb.backup_linux(runner, "test", Path(tmp_path))

    new = [FirewallRule("Yeni", Direction.OUTBOUND, Action.ALLOW, Protocol.TCP,
                        remote_ports="443", id="bbbbbbbbbbbb", log=True),
           FirewallRule("Gelen", Direction.INBOUND, Action.BLOCK, id="cccccccccccc")]
    assert nft.replace_own_rules(runner, new) == 2
    own = {r.id: r for r in nft.own_rules(runner.list_ruleset())}
    assert set(own) == {"bbbbbbbbbbbb", "cccccccccccc"} and own["bbbbbbbbbbbb"].log

    # Geçersiz port -> nft reddeder; önceki hal aynen kalır (atomik).
    bad = [FirewallRule("Bozuk", Direction.INBOUND, Action.BLOCK, id="dddddddddddd")]
    original_cmds = nft.rule_commands
    try:
        nft.rule_commands = lambda r: [{"add": {"rule": {  # type: ignore[assignment]
            "family": "inet", "table": "batcave", "chain": "yok", "expr": [{"drop": None}]}}}]
        with pytest.raises(nft.NftError):
            nft.replace_own_rules(runner, bad)
    finally:
        nft.rule_commands = original_cmds
    assert {r.id for r in nft.own_rules(runner.list_ruleset())} == {"bbbbbbbbbbbb",
                                                                    "cccccccccccc"}
    # Sistem tablosu dokunulmadan duruyor
    assert "system_fw" in runner.list_ruleset_text()

    # Tam yedek: nft -f ile gerçekten eski haline döner (yalnızca test namespace'inde).
    subprocess.run([find_nft(), "-f", str(backup)], check=True)
    assert {r.id for r in nft.own_rules(runner.list_ruleset())} == {"aaaaaaaaaaaa"}
    subprocess.run([find_nft(), "delete", "table", "ip", "system_fw"], check=True)
