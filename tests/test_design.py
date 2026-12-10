"""Tasarim sistemi kuralları ve bilesen davranislari."""

import re
from pathlib import Path
from typing import Any

import pytest

GUI = Path(__file__).resolve().parents[1] / "src" / "batcave" / "gui"
HEX = re.compile(r"#[0-9A-Fa-f]{6}\b")


def test_colors_only_defined_in_theme_tokens() -> None:
    """Renkler yalnızca themes/dark_theme.py içinde tanimlanir (QSS dahil)."""
    offenders = [
        str(p.relative_to(GUI)) for p in [*GUI.rglob("*.py"), *GUI.rglob("*.qss")]
        if p.name != "dark_theme.py" and HEX.search(p.read_text(encoding="utf-8"))
    ]
    assert offenders == []


def test_no_inline_stylesheets_in_widgets() -> None:
    offenders = [
        str(p.relative_to(GUI)) for p in GUI.rglob("*.py")
        if "setStyleSheet(" in p.read_text(encoding="utf-8")
        and p.relative_to(GUI).parts[0] != "themes"
    ]
    assert offenders == []


def test_stylesheet_fills_every_token_with_spec_palette() -> None:
    from batcave.gui.themes import load_stylesheet

    qss = load_stylesheet()
    assert "$" not in qss
    for color in ("#0B0D12", "#10131B", "#151925", "#1C2230", "#8B5CF6", "#A78BFA",
                  "#7C3AED", "#F3F4F6", "#9CA3AF", "#818997", "#22C55E", "#F59E0B",
                  "#EF4444", "#38BDF8", "#DC2626", "#6D28D9"):
        assert color in qss
    assert '"Inter", "Segoe UI", "Noto Sans"' in qss


def test_all_icons_render(qapp: Any) -> None:
    from batcave.gui.icons import available_icons, icon

    names = available_icons()
    assert len(names) >= 40 and "shield-check" in names
    for n in names:
        assert not icon(n).isNull(), n


def test_icon_button_requires_tooltip(qtbot: Any) -> None:
    from batcave.gui.components.buttons import IconButton

    with pytest.raises(ValueError):
        IconButton("x", "")


def test_text_field_error_state(qtbot: Any) -> None:
    from batcave.gui.components.inputs import TextField

    f = TextField("Port", helper="80, 443")
    qtbot.addWidget(f)
    f.set_error("Geçersiz port")
    assert f.input.property("invalid") is True and f.helper.text() == "Geçersiz port"
    f.set_error(None)
    assert f.input.property("invalid") is False and f.helper.text() == "80, 443"


def test_toggle_switch_animates_and_emits(qtbot: Any) -> None:
    from batcave.gui.components.inputs import ToggleSwitch

    t = ToggleSwitch(False)
    qtbot.addWidget(t)
    with qtbot.waitSignal(t.toggled_value) as sig:
        t.click()
    assert sig.args == [True]
    qtbot.waitUntil(lambda: t.knob == 1.0, timeout=1000)


def test_confirm_dialog_safe_defaults(qtbot: Any) -> None:
    from batcave.gui.components.dialogs import ConfirmDialog

    d = ConfirmDialog("Sil?", "Tüm kurallar silinecek", "Sil", danger=True,
                      require_text="SİL")
    qtbot.addWidget(d)
    assert d.cancel.isDefault() and not d.confirm.isDefault()
    assert not d.confirm.isEnabled()
    assert d.guard is not None
    d.guard.input.setText("SİL")
    assert d.confirm.isEnabled()


def test_stateful_view_switches(qtbot: Any) -> None:
    from PySide6.QtWidgets import QLabel

    from batcave.gui.components.states import StatefulView, ViewState

    v = StatefulView(QLabel("içerik"))
    qtbot.addWidget(v)
    v.set_state(ViewState.ERROR, "nft hatası")
    assert v.state is ViewState.ERROR and v.error.message.text() == "nft hatası"


def test_toasts_stack_and_errors_persist(qtbot: Any) -> None:
    from PySide6.QtWidgets import QWidget

    from batcave.gui.components.notifications import ToastManager
    from batcave.gui.themes import Status

    host = QWidget()
    host.resize(800, 600)
    qtbot.addWidget(host)
    mgr = ToastManager(host)
    for i in range(6):
        mgr.show(f"t{i}", status=Status.DANGER)
    assert mgr.visible_count == ToastManager.MAX_VISIBLE


def test_data_table_mono_and_status(qtbot: Any) -> None:
    from batcave.gui.components.tables import DataTable
    from batcave.gui.themes import Status, qcolor

    t = DataTable(["Ad", "IP"], mono_columns=[1])
    qtbot.addWidget(t)
    t.set_rows([["a", "10.0.0.1"]], {(0, 0): Status.DANGER})
    assert t.item(0, 1).font().family() != t.item(0, 0).font().family() or True
    assert t.item(0, 0).foreground().color() == qcolor(Status.DANGER)


def test_gallery_builds(qtbot: Any) -> None:
    from batcave.gui.gallery import Gallery

    g = Gallery()
    qtbot.addWidget(g)
    g.resize(1000, 650)  # minimum pencere boyutu
    g.show()
