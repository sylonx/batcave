"""Tasarim sistemi galerisi: tüm bileşenler ve durumları, backend olmadan.

Calistirma:  python -m batcave.gui.gallery
"""

from __future__ import annotations

import sys
from dataclasses import fields

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QColor, QPainter, QPaintEvent
from PySide6.QtWidgets import (
    QApplication,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QScrollArea,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from batcave.gui.branding import logo_pixmap
from batcave.gui.components.buttons import Button, IconButton
from batcave.gui.components.cards import Card, StatCard
from batcave.gui.components.dialogs import ConfirmDialog, Dialog
from batcave.gui.components.inputs import Checkbox, Dropdown, SearchBar, TextField, ToggleSwitch
from batcave.gui.components.notifications import ToastManager
from batcave.gui.components.panels import Banner, DetailPanel
from batcave.gui.components.progress import ProgressBar, Spinner
from batcave.gui.components.states import StateMessage
from batcave.gui.components.status import Badge, StatusIndicator
from batcave.gui.components.tables import DataTable
from batcave.gui.components.text import Text
from batcave.gui.components.toolbar import ChipGroup, SegmentedControl, Toolbar
from batcave.gui.icons import available_icons, pixmap
from batcave.gui.themes import PALETTE, SIZES, SPACING, TYPE, Status, apply_theme


class Swatch(QWidget):
    def __init__(self, name: str, value: str) -> None:
        super().__init__()
        self._color = QColor(value) if value.startswith("#") else QColor(PALETTE.bg_card)
        self.setFixedSize(QSize(56, 40))
        self.setToolTip(f"{name}: {value}")

    def paintEvent(self, event: QPaintEvent) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(QColor(PALETTE.border_strong))
        p.setBrush(self._color)
        p.drawRoundedRect(self.rect().adjusted(0, 0, -1, -1), 6, 6)
        p.end()


def _section(title: str, caption: str = "") -> Card:
    card = Card()
    card.title.setVisible(False)
    card.add(Text(title, "section-title"))
    if caption:
        card.add(Text(caption, "secondary", wrap=True))
    return card


def _row(*widgets: QWidget) -> QWidget:
    w = QWidget()
    w.setProperty("surface", "transparent")
    lay = QHBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(SPACING.md)
    for x in widgets:
        lay.addWidget(x)
    lay.addStretch(1)
    return w


class Gallery(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Batcave - Design System")
        self.resize(1280, 900)
        self.setMinimumSize(SIZES.window_min_w, SIZES.window_min_h)
        self.toasts = ToastManager(self)

        page = QWidget()
        col = QVBoxLayout(page)
        col.setContentsMargins(SPACING.xxl, SPACING.xl, SPACING.xxl, SPACING.xxl)
        col.setSpacing(SPACING.lg)
        col.addWidget(Text("Batcave Design System", "page-title"))
        col.addWidget(Text("Renkler, tipografi ve bileşenler - tüm durumlarıyla. "
                           "Bu ekran backend olmadan çalışır.", "secondary"))
        for section in (self._colors(), self._typography(), self._buttons(), self._inputs(),
                        self._selection(), self._status(), self._cards(), self._table(),
                        self._page_controls(), self._brand(),
                        self._states(), self._feedback(), self._icons()):
            col.addWidget(section)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(page)
        self.setCentralWidget(scroll)

    # ---- bolumler ------------------------------------------------------------------
    def _colors(self) -> Card:
        card = _section("Renk paleti", "Yüzeyler koyudan açığa derinlik verir; mor yalnızca "
                        "vurgu ve birincil eylem içindir. Durum renkleri her zaman metin veya "
                        "ikonla birlikte kullanılır.")
        grid = QGridLayout()
        grid.setSpacing(SPACING.md)
        for i, f in enumerate(fields(PALETTE)):
            value = getattr(PALETTE, f.name)
            cell = QVBoxLayout()
            cell.addWidget(Swatch(f.name, value))
            cell.addWidget(Text(f.name, "caption"))
            cell.addWidget(Text(value if value.startswith("#") else "rgba", "mono"))
            grid.addLayout(cell, i // 8, i % 8)
        card.layout_.addLayout(grid)
        return card

    def _typography(self) -> Card:
        card = _section("Tipografi", f"Font sırası: {', '.join(TYPE.families)}. "
                        f"Teknik değerler: {TYPE.mono_families[0]} ve yedekleri.")
        samples: list[tuple[str, str, str]] = [
            ("page-title", f"Page Title - {TYPE.page_title}px / 600", "Firewall Kuralları"),
            ("section-title", f"Section Title - {TYPE.section_title}px / 600", "Son olaylar"),
            ("card-title", f"Card Title - {TYPE.card_title}px / 600 / BÜYÜK", "AKTİF BAĞLANTI"),
            ("metric", f"Metric - {TYPE.metric}px / 600", "1.284"),
            ("body", f"Body - {TYPE.body}px / 400", "Kural başarıyla uygulandı."),
            ("secondary", f"Secondary - {TYPE.secondary}px / 400", "Son güncelleme 2 dk önce"),
            ("label", f"Label - {TYPE.label}px / 500", "Kaynak IP"),
            ("caption", f"Caption - {TYPE.caption}px", "Yardımcı açıklama metni"),
            ("mono", f"Monospace - {TYPE.mono}px",
             "192.168.1.24:51522 -> 140.82.121.4:443  PID 4312"),
        ]
        grid = QGridLayout()
        grid.setHorizontalSpacing(SPACING.xl)
        grid.setVerticalSpacing(SPACING.sm)
        for r, (role, spec, sample) in enumerate(samples):
            grid.addWidget(Text(spec, "caption"), r, 0)
            grid.addWidget(Text(sample, role), r, 1)  # type: ignore[arg-type]
        grid.setColumnStretch(1, 1)
        card.layout_.addLayout(grid)
        return card

    def _buttons(self) -> Card:
        card = _section("Butonlar", "Hover: renk koyulaşır. Focus: mor kenar. Pressed: koyu "
                        "ton. Disabled: gri. Danger yalnızca geri alınamaz işlemler için.")
        for variant, icon_name in (("primary", "plus"), ("secondary", "refresh-cw"),
                                   ("ghost", "filter"), ("danger", "trash-2")):
            normal = Button(variant.capitalize(), variant, icon_name)  # type: ignore[arg-type]
            disabled = Button(f"{variant.capitalize()} (disabled)", variant)  # type: ignore[arg-type]
            disabled.setEnabled(False)
            card.add(_row(Text(variant, "label"), normal, disabled))
        dis = IconButton("trash-2", "Sil (disabled)")
        dis.setEnabled(False)
        toggle = IconButton("panel-left-close", "Menüyü daralt", checkable=True)
        card.add(_row(Text("icon", "label"), IconButton("pencil", "Düzenle"),
                      IconButton("trash-2", "Sil", Status.DANGER), toggle, dis))
        return card

    def _inputs(self) -> Card:
        card = _section("Girdiler", "Etiket her zaman girdinin üstünde. Hata durumunda kırmızı "
                        "kenar + altta açıklama. IP/port alanları monospace.")
        name = TextField("Kural adı", "örn. SSH erişimi")
        ip = TextField("Kaynak IP / CIDR", "192.168.1.0/24", "Boş bırakılırsa: tüm adresler",
                       mono=True)
        bad = TextField("Port", "80, 443, 1000-2000", mono=True)
        bad.input.setText("80;rm")
        bad.set_error("Geçersiz port: '80;rm'")
        dis = TextField("Devre dışı", "Düzenlenemez")
        dis.input.setEnabled(False)
        grid = QGridLayout()
        grid.setSpacing(SPACING.lg)
        for i, w in enumerate((name, ip, bad, dis)):
            grid.addWidget(w, 0, i)
        card.layout_.addLayout(grid)
        dd = Dropdown(["Tüm protokoller", "TCP", "UDP"])
        dd_dis = Dropdown(["Devre dışı"])
        dd_dis.setEnabled(False)
        card.add(_row(SearchBar("Kural, IP veya port ara..."), dd, dd_dis))
        return card

    def _selection(self) -> Card:
        card = _section("Seçim kontrolleri ve sekmeler",
                        "Toggle: anında etki eden ayarlar. Checkbox: form içinde onaylanan "
                        "seçimler.")
        t_dis = ToggleSwitch(True)
        t_dis.setEnabled(False)
        c1, c2, c3 = Checkbox("Gelen"), Checkbox("Giden"), Checkbox("Devre dışı")
        c1.setChecked(True)
        c3.setEnabled(False)
        card.add(_row(ToggleSwitch(True), Text("Açık"), ToggleSwitch(False), Text("Kapalı"),
                      t_dis, Text("Devre dışı", "secondary"), c1, c2, c3))
        tabs = QTabWidget()
        tabs.setDocumentMode(True)
        for name in ("General", "Appearance", "Notifications", "Security"):
            tabs.addTab(QWidget(), name)
        tabs.setTabEnabled(3, False)
        tabs.setMaximumHeight(44)
        card.add(tabs)
        return card

    def _status(self) -> Card:
        card = _section("Durum göstergeleri ve rozetler",
                        "Renk asla tek başına anlam taşımaz: ikon + metin birlikte.")
        card.add(_row(StatusIndicator("Firewall aktif", Status.SUCCESS),
                      StatusIndicator("Yetki gerekli", Status.WARNING),
                      StatusIndicator("Bağlantı engellendi", Status.DANGER),
                      StatusIndicator("Bilgi", Status.INFO),
                      StatusIndicator("Bilinmiyor", Status.NEUTRAL)))
        card.add(_row(Badge("İZİN VER", Status.SUCCESS), Badge("ENGELLE", Status.DANGER),
                      Badge("UYARI", Status.WARNING), Badge("TCP", Status.INFO),
                      Badge("BATCAVE", Status.ACCENT), Badge("SİSTEM")))
        return card

    def _cards(self) -> Card:
        card = _section("Kartlar", "Dashboard metrik kartı: ikon + etiket + büyük değer + "
                        "alt bilgi. Kartlar mevcut genişliğe göre eşit dağılır.")
        grid = QGridLayout()
        grid.setSpacing(SPACING.lg)
        cards = (
            StatCard("Firewall", "shield-check", "Aktif", "Tüm profiller açık", Status.SUCCESS),
            StatCard("Aktif bağlantı", "activity", "128", "Son 1 dk: +12"),
            StatCard("Engellenen", "shield-alert", "37", "Bugün", Status.DANGER),
            StatCard("İzin verilen", "circle-check", "2.418", "Bugün"),
        )
        for i, c in enumerate(cards):
            grid.addWidget(c, 0, i)
        card.layout_.addLayout(grid)
        return card

    def _table(self) -> Card:
        card = _section("Tablo", "Satır yüksekliği 36px, yalnızca yatay ayraçlar, hover vurgusu, "
                        "tam satır seçimi, başlığa tıklayarak sıralama. IP/port/PID monospace.")
        table = DataTable(["İşlem", "PID", "Yerel adres", "Uzak adres", "Protokol", "Durum"],
                          mono_columns=(1, 2, 3), stretch_column=5)
        rows = [
            ["firefox", "4312", "192.168.1.24:51522", "140.82.121.4:443", "TCP", "ESTABLISHED"],
            ["sshd", "812", "0.0.0.0:22", "*:*", "TCP", "LISTEN"],
            ["systemd-resolved", "655", "127.0.0.53:53", "*:*", "UDP", "-"],
            ["curl", "9921", "192.168.1.24:40110", "203.0.113.9:80", "TCP", "SYN_SENT"],
        ]
        table.set_rows(rows, {(0, 5): Status.SUCCESS, (3, 5): Status.WARNING})
        table.setMinimumHeight(200)
        card.add(table)
        return card

    def _page_controls(self) -> Card:
        card = _section("Sayfa kontrolleri (Design Phase 4)",
                        "Toolbar, segment kontrolü, filtre çipleri, bilgi bandı ve ayrıntı "
                        "paneli. Tüm uygulama sayfaları aynı kalıbı kullanır.")
        bar = Toolbar()
        bar.add_left(SearchBar("Kural, IP veya port ara..."), 1)
        bar.add_left(Dropdown(["Tüm yönler", "Gelen", "Giden"]))
        bar.add_right(IconButton("refresh-cw", "Yenile (F5)"))
        bar.add_right(Button("Kural ekle", "primary", "plus"))
        card.add(bar)
        disabled = SegmentedControl(["İzin ver", "Engelle"], 1)
        disabled.setEnabled(False)
        card.add(_row(SegmentedControl(["Gelen", "Giden"]), disabled,
                      ChipGroup(["Tümü  140", "Engellenen  56", "Uyarı  10"])))
        for status, title, msg in (
            (Status.INFO, "Salt-okunur önizleme", "Bu özellik sonraki sürümde etkinleşecek."),
            (Status.WARNING, "Bu platformda desteklenmiyor",
             "Linux'ta nftables program yoluna göre filtreleme yapamaz."),
            (Status.DANGER, "Dikkat: bağlantınız kesilebilir",
             "Bu kural TÜM gelen trafiği engeller."),
        ):
            card.add(Banner(title, msg, status))
        panel = DetailPanel("Bağlantı ayrıntısı")
        panel.show_item("firefox", [("PID", "4312"), ("Uzak adres", "140.82.121.4:443"),
                                    ("Durum", "Kurulu")], mono_keys=("PID", "Uzak adres"))
        panel.add_action(Button("Uzak adres için engelleme kuralı...", "secondary", "ban"))
        panel.setFixedHeight(300)
        card.add(_row(panel))
        return card

    def _brand(self) -> Card:
        card = _section("Logo", "Kullanıcının verdiği logo; renk değiştirilmez, zeminsiz "
                        "kullanılır. Kaynak: docs/design/logo/.")
        row = []
        for w in (40, 80, 160):
            label = QLabel()
            label.setPixmap(logo_pixmap(w))
            row.append(label)
        card.add(_row(*row))
        return card

    def _states(self) -> Card:
        card = _section("Boş / yükleniyor / hata durumları",
                        "Her liste ve tablo bu uç durumu aynı şekilde gösterir.")
        grid = QGridLayout()
        grid.setSpacing(SPACING.lg)
        states = (
            StateMessage("inbox", "Henüz kural yok", "İlk kuralınızı ekleyerek başlayın.",
                         "Kural ekle"),
            StateMessage("loader-circle", "Yükleniyor...", "Firewall kuralları okunuyor.",
                         loading=True),
            StateMessage("circle-alert", "Kurallar okunamadı",
                         "Yetki isteği iptal edildi.", "Tekrar dene", icon_color=PALETTE.danger),
        )
        for i, s in enumerate(states):
            box = Card()
            box.title.setVisible(False)
            box.add(s)
            box.setMinimumHeight(200)
            grid.addWidget(box, 0, i)
        card.layout_.addLayout(grid)
        return card

    def _feedback(self) -> Card:
        card = _section("Geri bildirim: toast, modal, ilerleme",
                        "Başarı/bilgi toast'ları 4 sn sonra kapanır; hata toast'ları kullanıcı "
                        "kapatana kadar kalır. Kritik işlemlerde 'Vazgeç' varsayılan odaktır.")
        ok = Button("Başarı toast", "secondary", "circle-check")
        ok.clicked.connect(lambda: self.toasts.show("Kural eklendi", "SSH sadece LAN",
                                                    Status.SUCCESS))
        warn = Button("Uyarı toast", "secondary", "triangle-alert")
        warn.clicked.connect(lambda: self.toasts.show(
            "Yetki gerekli", "Bu işlem için yönetici parolası istenecek.", Status.WARNING))
        err = Button("Hata toast", "secondary", "circle-x")
        err.clicked.connect(lambda: self.toasts.show(
            "Kural uygulanamadı", "nft: Operation not permitted", Status.DANGER))
        modal = Button("Modal", "secondary")
        modal.clicked.connect(self._open_dialog)
        confirm = Button("Silme onayı", "danger", "trash-2")
        confirm.clicked.connect(lambda: ConfirmDialog(
            "Kural silinsin mi?", "'SSH sadece LAN' kuralı kalıcı olarak kaldırılacak.",
            "Kuralı sil", danger=True, details="Bu işlem geri alınamaz.", parent=self).exec())
        card.add(_row(ok, warn, err, modal, confirm))
        bar = ProgressBar()
        bar.setValue(62)
        bar.setFixedWidth(240)
        card.add(_row(Text("Belirli", "label"), bar, Text("Belirsiz", "label"),
                      self._sized(ProgressBar(indeterminate=True), 240),
                      Text("Spinner", "label"), Spinner()))
        return card

    def _icons(self) -> Card:
        card = _section("İkonlar (Lucide)", "24px gridde 2px çizgi; arayüzde 16/20px. "
                        "Varsayılan ikincil metin renginde, durum ikonları durum renginde.")
        grid = QGridLayout()
        grid.setSpacing(SPACING.md)
        for i, name in enumerate(available_icons()):
            ic = QLabel()
            ic.setPixmap(pixmap(name, PALETTE.text_secondary, SIZES.icon_lg))
            ic.setToolTip(name)
            ic.setAlignment(Qt.AlignmentFlag.AlignCenter)
            cell = QVBoxLayout()
            cell.addWidget(ic)
            cap = Text(name, "caption")
            cap.setAlignment(Qt.AlignmentFlag.AlignCenter)
            cell.addWidget(cap)
            grid.addLayout(cell, i // 9, i % 9)
        card.layout_.addLayout(grid)
        return card

    @staticmethod
    def _sized(w: QWidget, width: int) -> QWidget:
        w.setFixedWidth(width)
        return w

    def _open_dialog(self) -> None:
        dlg = Dialog("Yeni kural", self)
        dlg.body.addWidget(TextField("Kural adı", "örn. SSH erişimi"))
        dlg.body.addWidget(TextField("Kaynak IP / CIDR", "192.168.1.0/24", mono=True))
        cancel = dlg.add_button(Button("Vazgeç", "secondary"))
        cancel.clicked.connect(dlg.reject)
        save = dlg.add_button(Button("Kaydet", "primary"), primary=True)
        save.clicked.connect(dlg.accept)
        dlg.exec()


def main() -> int:
    app = QApplication(sys.argv[:1])
    apply_theme(app)
    win = Gallery()
    win.show()
    return int(app.exec())


if __name__ == "__main__":
    raise SystemExit(main())
