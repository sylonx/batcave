"""Design Phase 6: yerlesim testleri. Her sayfa, her pencere boyutunda ve iki platformda
kesilmeden ve tasmadan cizilmeli (backend'siz demo verisiyle)."""

from __future__ import annotations

from typing import Any

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import (  # noqa: E402
    QAbstractItemView,
    QComboBox,
    QLabel,
    QPushButton,
    QScrollArea,
    QWidget,
)

from batcave.gui.demo import demo_window  # noqa: E402
from batcave.gui.main_window import MainWindow
from batcave.gui.navigation import NAV_ITEMS  # noqa: E402
from tests.conftest import resize_or_skip  # noqa: E402

SIZES = [(1000, 650), (1440, 900), (1920, 1080), (2560, 1440)]


@pytest.fixture(scope="module", params=["linux", "windows"])
def window(request: Any, qapp: Any) -> Any:
    w = demo_window(request.param)
    w.show()
    yield w
    w.close()
    w.deleteLater()


def _settle(qtbot: Any) -> None:
    """Yerleşimin oturmasını bekle: kenar çubuğu daralma/genişleme animasyonu bitmeden
    içerik geçici olarak dardır (yavaş CI makinesinde ölçüm yanlış çıkıyordu)."""
    from PySide6.QtCore import QAbstractAnimation
    from PySide6.QtWidgets import QApplication

    from batcave.gui.components.sidebar import Sidebar

    qtbot.wait(80)
    bars = [w for w in QApplication.allWidgets() if isinstance(w, Sidebar)]
    qtbot.waitUntil(lambda: all(b._anim.state() == QAbstractAnimation.State.Stopped
                                for b in bars), timeout=3000)
    qtbot.wait(30)


def _inside_view(w: QWidget) -> bool:
    p = w.parentWidget()
    while p is not None:
        if isinstance(p, QAbstractItemView):
            return True
        p = p.parentWidget()
    return False


def _clipped(page: QWidget) -> list[str]:
    problems = []
    for w in page.findChildren(QWidget):
        if not w.isVisible() or _inside_view(w) or w.width() == 0:
            continue
        if isinstance(w, QPushButton) and w.text():
            if w.width() + 1 < w.sizeHint().width():
                problems.append(f"buton kesik: {w.text()!r} {w.width()}<{w.sizeHint().width()}")
        elif isinstance(w, QComboBox):
            if w.width() + 4 < w.sizeHint().width():
                problems.append(
                    f"liste kesik: {w.currentText()!r} {w.width()}<{w.sizeHint().width()}")
        elif isinstance(w, QLabel) and w.text() and not w.wordWrap() and w.pixmap().isNull():
            if w.width() + 1 < w.sizeHint().width():
                problems.append(f"metin kesik: {w.text()[:40]!r}")
    return problems


def _overflow_culprits(page: QWidget, limit: int) -> str:
    """Taşmaya yol açan en derin görünür bileşenler (CI'da farklı fontla hata ayıklamak için)."""
    found = []
    for w in page.findChildren(QWidget):
        if not w.isVisible() or _inside_view(w):
            continue
        right = w.mapTo(page, w.rect().topRight()).x()
        deeper = any(c.isVisible() and c.mapTo(page, c.rect().topRight()).x() > limit
                     for c in w.findChildren(QWidget))
        if right > limit and not deeper:
            text = getattr(w, "text", lambda: "")() if hasattr(w, "text") else ""
            found.append(f"{type(w).__name__}({str(text)[:25]!r}) sağ={right} "
                         f"min={w.minimumSizeHint().width()}/{w.minimumWidth()}")
    return "; ".join(found[:4])


@pytest.mark.parametrize(("width", "height"), SIZES)
def test_pages_fit_without_clipping(window: MainWindow, qtbot: Any, width: int,
                                    height: int) -> None:
    resize_or_skip(window, width, height)
    _settle(qtbot)
    failures = []
    for item in NAV_ITEMS:
        window.navigate(item.key)
        _settle(qtbot)
        page = window.current_page()
        scroll = page.parentWidget().parentWidget()
        assert isinstance(scroll, QScrollArea)
        if scroll.horizontalScrollBar().isVisible():
            limit = scroll.viewport().width()
            failures.append(f"{item.key}: yatay taşma (görünüm {limit}, sayfa "
                            f"{page.minimumSizeHint().width()}) {_overflow_culprits(page, limit)}")
        failures += [f"{item.key}: {p}" for p in _clipped(page)]
        failures += [f"{item.key}/header: {p}" for p in _clipped(window.header)]
    assert failures == []


def test_sidebar_collapses_on_small_window(window: MainWindow, qtbot: Any) -> None:
    resize_or_skip(window, 1000, 650)
    _settle(qtbot)
    assert window.sidebar.collapsed
    resize_or_skip(window, 1440, 900)
    _settle(qtbot)
    assert not window.sidebar.collapsed


def test_rules_toolbar_wraps_filters_when_narrow(window: MainWindow, qtbot: Any) -> None:
    window.navigate("rules")
    resize_or_skip(window, 1000, 650)
    _settle(qtbot)
    bar = window.rules_page.direction_filter.parentWidget()
    # Tek satira sigmiyorsa filtreler ikinci satira iner (font olculerine gore degisir)
    assert bar.wrapped == (bar._needed_width() > bar.width())
    for f in bar._filters:
        assert f.width() + 4 >= f.sizeHint().width()
    resize_or_skip(window, 1920, 1080)
    _settle(qtbot)
    assert not bar.wrapped
    # Zorla dar: her durumda kirilmali
    resize_or_skip(window, 1000, 650)
    window.sidebar.set_collapsed(False, animate=False)
    _settle(qtbot)
    assert bar.wrapped == (bar._needed_width() > bar.width())


def test_readable_pages_are_centered_on_wide_screens(window: MainWindow, qtbot: Any) -> None:
    resize_or_skip(window, 2560, 1440)
    window.navigate("settings")
    _settle(qtbot)
    page = window.settings_page
    assert page.width() <= page.READABLE_WIDTH
    viewport = page.parentWidget()
    left = page.x()
    right = viewport.width() - page.x() - page.width()
    assert abs(left - right) <= 2


# ---- erisilebilirlik ----------------------------------------------------------------------


def _contrast(a: str, b: str) -> float:
    def lum(h: str) -> float:
        h = h.lstrip("#")
        rgb = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
        lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]

    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_text_colors_meet_wcag_aa() -> None:
    from batcave.gui.themes import PALETTE as P

    surfaces = (P.bg_main, P.bg_sidebar, P.bg_card, P.bg_elevated)
    for token in ("text_primary", "text_secondary", "text_muted", "primary_secondary",
                  "success", "warning", "info"):
        for bg in surfaces:
            assert _contrast(getattr(P, token), bg) >= 4.5, (token, bg)
    # Kirmizi metin (hata/engelle) kartlar uzerinde AA; en acik yuzeyde buyuk metin siniri
    for bg in (P.bg_main, P.bg_sidebar, P.bg_card):
        assert _contrast(P.danger, bg) >= 4.5
    for bg in (P.button_primary, P.button_primary_hover, P.button_danger,
               P.button_danger_hover):
        assert _contrast(P.text_on_primary, bg) >= 4.5, bg


def test_icon_buttons_have_accessible_names(window: MainWindow) -> None:
    from batcave.gui.components.buttons import IconButton

    for b in window.findChildren(IconButton):
        assert b.accessibleName() and b.toolTip()


def test_keyboard_reaches_rules_controls(window: MainWindow, qtbot: Any) -> None:
    from PySide6.QtCore import Qt

    resize_or_skip(window, 1440, 900)
    window.navigate("rules")
    _settle(qtbot)
    page = window.rules_page
    wanted = {page.search, page.direction_filter, page.action_filter, page.owner_filter,
              page.state_filter, page.add_button, page.table}
    for w in wanted:
        assert w.focusPolicy() & Qt.FocusPolicy.TabFocus, w
    seen = set()
    w: QWidget | None = page.search
    for _ in range(40):
        assert w is not None
        seen.add(w)
        w = w.nextInFocusChain()
    assert wanted <= seen


def test_initial_focus_is_not_on_a_nav_item(qapp: Any, qtbot: Any) -> None:
    """Acilista odak halkasi bir menü ogesinde durursa ikinci bir seçim gibi görünür."""
    w = demo_window("linux")
    qtbot.addWidget(w)
    w.show()
    w.activateWindow()
    qtbot.waitExposed(w)
    _settle(qtbot)
    focus = w.focusWidget()
    assert focus is None or focus.property("variant") != "nav"
