"""Phase 7: dashboard sayaçları, olay saklama süresi ve ilgili ayarlar.

Gerçek sistem kayıtlarına dokunulmaz: bellek içi SQLite ve geçici dizin kullanılır.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from batcave.gui.data.events import LogManagerEventsProvider
from batcave.models.event import EventCategory, EventRecord
from batcave.services.database_manager import DatabaseManager
from batcave.services.log_manager import LogManager
from batcave.services.settings_manager import Settings, SettingsManager

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


def _logs() -> LogManager:
    db = DatabaseManager(":memory:")
    db.initialize()
    return LogManager(db)


def _add(lm: LogManager, when: datetime, cat: EventCategory, msg: str) -> None:
    lm.add([EventRecord(when, cat, msg)])


def test_prune_removes_only_old_events() -> None:
    lm = _logs()
    _add(lm, NOW - timedelta(days=40), EventCategory.BLOCKED, "eski")
    _add(lm, NOW - timedelta(days=2), EventCategory.BLOCKED, "yeni")
    assert lm.prune(30, now=NOW) == 1
    assert [e.message for e in lm.recent()] == ["yeni"]
    assert lm.prune(30, now=NOW) == 0


@pytest.mark.parametrize("days", [0, -1, 4000])
def test_prune_rejects_invalid_days(days: int) -> None:
    with pytest.raises(ValueError):
        _logs().prune(days, now=NOW)


def test_count_since_groups_by_category() -> None:
    lm = _logs()
    _add(lm, NOW - timedelta(days=1), EventCategory.BLOCKED, "dün")
    for i in range(3):
        _add(lm, NOW + timedelta(minutes=i), EventCategory.BLOCKED, f"b{i}")
    _add(lm, NOW, EventCategory.ALLOWED, "a")
    _add(lm, NOW, EventCategory.RULE_CHANGE, "r")
    counts = lm.count_since(NOW - timedelta(hours=1))
    assert counts == {EventCategory.BLOCKED: 3, EventCategory.ALLOWED: 1,
                      EventCategory.RULE_CHANGE: 1}


def test_provider_counts_since_accepts_local_time() -> None:
    lm = _logs()
    _add(lm, datetime.now(UTC), EventCategory.BLOCKED, "şimdi")
    provider = LogManagerEventsProvider(lm)
    today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    assert provider.counts_since(today)[EventCategory.BLOCKED] == 1
    assert LogManagerEventsProvider(None).counts_since(today) == {}


def test_provider_apply_retention() -> None:
    lm = _logs()
    _add(lm, datetime.now(UTC) - timedelta(days=10), EventCategory.SYSTEM, "eski")
    _add(lm, datetime.now(UTC), EventCategory.SYSTEM, "yeni")
    assert LogManagerEventsProvider(lm).apply_retention(7) == 1
    assert LogManagerEventsProvider(None).apply_retention(7) == 0


@pytest.mark.parametrize("value", [0, 366, True, "30"])
def test_retention_setting_validation(value: object) -> None:
    with pytest.raises(ValueError):
        Settings(log_retention_days=value).validate()  # type: ignore[arg-type]


def test_retention_setting_round_trip(tmp_path: Path) -> None:
    sm = SettingsManager(tmp_path / "settings.json")
    sm.load()
    assert sm.settings.log_retention_days == 30
    sm.settings.log_retention_days = 90
    sm.save()
    assert json.loads((tmp_path / "settings.json").read_text())["log_retention_days"] == 90
    assert SettingsManager(tmp_path / "settings.json").load().log_retention_days == 90


def test_settings_save_applies_retention(qtbot: object, monkeypatch: pytest.MonkeyPatch) -> None:
    from batcave.gui.demo import demo_manager
    from batcave.gui.main_window import MainWindow

    win = MainWindow(demo_manager("linux"))
    qtbot.addWidget(win)  # type: ignore[attr-defined]
    calls: list[int] = []
    monkeypatch.setattr(win.providers.events, "apply_retention", calls.append, raising=False)
    win.settings_page.saved.emit({"log_retention_days": 14})
    assert calls == [14]


def test_retention_failure_is_reported(qtbot: object, monkeypatch: pytest.MonkeyPatch) -> None:
    from batcave.gui.demo import demo_manager
    from batcave.gui.main_window import MainWindow

    win = MainWindow(demo_manager("linux"))
    qtbot.addWidget(win)  # type: ignore[attr-defined]

    def boom(days: int) -> int:
        raise OSError("disk dolu")

    notes: list[str] = []
    monkeypatch.setattr(win.providers.events, "apply_retention", boom, raising=False)
    monkeypatch.setattr(win.notifications, "notify", lambda title, *a, **k: notes.append(title))
    win.settings_page.saved.emit({"log_retention_days": 14})
    assert notes == ["Eski olaylar silinemedi"]


# ---- sistem kuralları (gerçek iptables-nft çıktısı, Docker benzeri) ------------------------
DOCKER_RULESET = Path(__file__).parent / "data" / "docker_iptables_nft.json"


def _docker_rows() -> dict[str, list[str]]:
    from batcave.backends import nft
    from batcave.gui.data.rules import rule_row

    items = json.loads(DOCKER_RULESET.read_text(encoding="utf-8"))["nftables"]
    _, rules = nft.parse_ruleset(items)
    return {r.name: rule_row(r)[1:7] for r in rules}


def test_system_rules_show_real_match_details() -> None:
    rows = _docker_rows()
    assert rows["ip filter/INPUT #20"] == ["Gelen", "İzin ver", "TCP", "10.0.0.0/8",
                                           "Herhangi", "22"]
    assert rows["ip filter/INPUT #19"][2] == "ICMP"
    assert rows["ip filter/DOCKER #17"] == ["Yönlendirme", "İzin ver", "TCP",
                                            "Arayüz docker0 hariç",
                                            "172.17.0.2 · arayüz docker0", "80"]
    assert rows["ip filter/FORWARD #6"][:2] == ["Yönlendirme", "Zincir: DOCKER-USER"]
    assert rows["ip filter/DOCKER-USER #16"][1] == "Geri dön"
    assert rows["ip filter/DOCKER-ISOLATION-STAGE-2 #14"][1] == "Engelle"


def test_system_nat_rules_and_inherited_hooks() -> None:
    rows = _docker_rows()
    assert rows["ip nat/POSTROUTING #7"][:4] == ["Son yönlendirme", "NAT (maskeleme)", "Tümü",
                                                 "172.17.0.0/16"]
    assert rows["ip nat/OUTPUT #5"][4] == "127.0.0.0/8 hariç"
    # nat/DOCKER hem PREROUTING hem OUTPUT'tan çağrılıyor.
    assert rows["ip nat/DOCKER #9"][:3] == ["Birden çok", "Hedef NAT", "TCP"]
    assert rows["ip nat/DOCKER #9"][5] == "8080"


def test_system_rule_summary_in_view_dialog(qtbot: object) -> None:
    from batcave.backends import nft
    from batcave.gui.data.rules import system_rule_summary

    items = json.loads(DOCKER_RULESET.read_text(encoding="utf-8"))["nftables"]
    rule = next(r for r in nft.parse_ruleset(items)[1] if r.name == "ip nat/POSTROUTING #7")
    text = system_rule_summary(rule)
    assert "Yön: Son yönlendirme" in text and "Eylem: NAT (maskeleme)" in text
    assert "iptables target MASQUERADE" in rule.description


def test_navigation_is_turkish() -> None:
    from batcave.gui.navigation import NAV_ITEMS

    assert [i.title for i in NAV_ITEMS] == [
        "Genel Bakış", "Firewall Kuralları", "Aktif Bağlantılar", "Uygulama Denetimi",
        "Güvenlik Olayları", "Ağ İzleme", "Ayarlar", "Hakkında"]


def test_table_resizes_for_new_data_until_user_adjusts(qtbot: object) -> None:
    from batcave.gui.components.tables import DataTable

    table = DataTable(("Ad", "Eylem", "Port"), stretch_column=0)
    qtbot.addWidget(table)  # type: ignore[attr-defined]
    table.resize(900, 400)
    table.show()
    table.set_rows([["a", "İzin", "1"]])
    narrow = table.columnWidth(1)
    table.set_rows([["a", "İzin", "1"], ["b", "Zincir: DOCKER-USER", "2"]])
    assert table.columnWidth(1) > narrow          # yeni içeriğe göre büyüdü
    table.setColumnWidth(1, 150)                  # kullanıcı elle ayarladı
    table.set_rows([["a", "x", "1"], ["b", "y", "2"], ["c", "z", "3"]])
    assert table.columnWidth(1) == 150


def test_table_fits_viewport_without_horizontal_scroll(qtbot: object) -> None:
    from batcave.gui.components.tables import DataTable

    table = DataTable(("Ad", "A", "B", "C"), stretch_column=0)
    qtbot.addWidget(table)  # type: ignore[attr-defined]
    table.resize(700, 400)
    table.show()
    long = "x" * 60
    table.set_rows([[long, long, long, long]])
    total = sum(table.columnWidth(c) for c in range(4))
    assert total <= table.viewport().width()
