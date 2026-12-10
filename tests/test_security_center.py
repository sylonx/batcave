"""Windows Güvenlik Merkezi'ndeki üçüncü taraf ürün uyarısı (sahte WMI nesneleriyle)."""

from __future__ import annotations

import logging
from types import SimpleNamespace
from typing import Any

import pytest

from batcave.backends.windows_security_center import (
    SecurityCenterUnavailable,
    SecurityProduct,
    parse_products,
    third_party_active,
)
from batcave.gui.data import dashboard as d
from batcave.gui.demo import demo_manager
from batcave.gui.pages.dashboard import DashboardPage

# Gerçek makinelerde görülen productState değerleri.
DEFENDER_ON = 397568   # 0x061100
DEFENDER_OFF = 393472  # 0x060100
KASPERSKY_ON = 266240  # 0x041000
SNOOZED = 0x062100


def wmi(name: str, state: Any) -> SimpleNamespace:
    return SimpleNamespace(displayName=name, productState=state)


def test_parse_merges_firewall_and_antivirus_entries() -> None:
    products = parse_products(
        [wmi("Kaspersky Total Security", KASPERSKY_ON)],
        [wmi("Kaspersky Total Security", KASPERSKY_ON), wmi("Windows Defender", DEFENDER_OFF)],
    )
    assert products == [
        SecurityProduct("Kaspersky Total Security", frozenset({"firewall", "antivirus"}), True),
        SecurityProduct("Windows Defender", frozenset({"antivirus"}), False),
    ]
    assert products[0].is_firewall and not products[1].is_firewall


def test_product_state_decoding() -> None:
    def state(value: Any) -> bool | None:
        return parse_products([], [wmi("X", value)])[0].enabled

    assert state(DEFENDER_ON) is True
    assert state(DEFENDER_OFF) is False
    assert state(SNOOZED) is None      # ertelendi: kesin kapalı değil
    assert state(None) is None and state("397568") is None and state(-1) is None


def test_parse_skips_nameless_entries() -> None:
    assert parse_products([wmi("", KASPERSKY_ON), SimpleNamespace()], []) == []


def test_third_party_excludes_microsoft_and_disabled() -> None:
    products = parse_products(
        [wmi("ESET Firewall", KASPERSKY_ON)],
        [wmi("Windows Defender", DEFENDER_ON), wmi("Microsoft Defender Antivirus", DEFENDER_ON),
         wmi("Avast Antivirus", DEFENDER_OFF), wmi("Norton 360", SNOOZED)],
    )
    assert [p.name for p in third_party_active(products)] == ["ESET Firewall", "Norton 360"]


def _provider(family: str, source: Any) -> d.LiveDashboardProvider:
    return d.LiveDashboardProvider(demo_manager(family), security_center=source)


def test_live_provider_queries_only_on_windows() -> None:
    def boom() -> list[SecurityProduct]:
        raise AssertionError("Linux'ta Güvenlik Merkezi sorgulanmamalı")

    assert _provider("linux", boom).security_products() == []
    found = parse_products([wmi("Kaspersky", KASPERSKY_ON)], [wmi("Windows Defender", 0)])
    assert [p.name for p in _provider("windows", lambda: found).security_products()] == [
        "Kaspersky"]


def test_live_provider_unavailable_is_logged_not_shown(caplog: pytest.LogCaptureFixture) -> None:
    def unavailable() -> list[SecurityProduct]:
        raise SecurityCenterUnavailable("SecurityCenter2 yok")

    with caplog.at_level(logging.WARNING):
        assert _provider("windows", unavailable).security_products() == []
    assert "SecurityCenter2 yok" in caplog.text


def _page(qtbot: Any, products: Any) -> DashboardPage:
    mgr = demo_manager("windows")
    provider = d.DemoDashboardProvider(mgr)
    provider.security_products = products  # type: ignore[method-assign]
    page = DashboardPage(mgr, provider)
    qtbot.addWidget(page)
    page.resize(1300, 900)
    page.show()
    return page


def test_dashboard_warns_about_third_party_firewall(qtbot: Any) -> None:
    found = parse_products([wmi("Kaspersky Total Security", KASPERSKY_ON)], [])
    page = _page(qtbot, lambda: found)
    banner = page.security_banner
    qtbot.waitUntil(banner.isVisible, timeout=3000)
    assert banner.title.text() == "Başka bir güvenlik yazılımı etkin"
    assert "Kaspersky Total Security kendi güvenlik duvarını" in banner.message.text()


def test_dashboard_antivirus_only_message(qtbot: Any) -> None:
    found = parse_products([], [wmi("Avast Antivirus", KASPERSKY_ON)])
    page = _page(qtbot, lambda: found)
    qtbot.waitUntil(page.security_banner.isVisible, timeout=3000)
    assert "Avast Antivirus Windows Güvenlik Merkezi'ne kayıtlı" in (
        page.security_banner.message.text())


def test_dashboard_no_banner_without_products(qtbot: Any) -> None:
    calls: list[int] = []
    page = _page(qtbot, lambda: calls.append(1) or [])
    qtbot.waitUntil(lambda: calls == [1], timeout=3000)
    qtbot.wait(50)
    assert not page.security_banner.isVisible()


def test_dashboard_unexpected_error_is_shown(qtbot: Any) -> None:
    def broken() -> list[SecurityProduct]:
        raise RuntimeError("WMI patladı")

    page = _page(qtbot, broken)
    qtbot.waitUntil(page.security_banner.isVisible, timeout=3000)
    assert page.security_banner.title.text() == "Güvenlik yazılımları denetlenemedi"
    assert page.security_banner.message.text() == "WMI patladı"
