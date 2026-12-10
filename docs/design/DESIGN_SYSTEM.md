# Batcave UI/UX Design System

Durum: **Design Phase 1–3 (Design System, Main Window, Dashboard) tamamlandı.** Diğer
sayfalar sonraki tasarım aşamalarında bu belgeye eklenecek.

Canlı örnekler (backend gerektirmez, sisteme hiçbir çağrı yapmaz):
`python -m batcave.gui.gallery` (bileşenler), `python -m batcave.gui.demo [--platform windows]` (ana pencere).
Ekran görüntüleri: `docs/design_system_1.png`, `docs/design_system_2.png`.

## 1. Tasarım ilkeleri

| İlke | Uygulamada anlamı |
|---|---|
| Profesyonel güvenlik yazılımı | Neon, parlama, gradyan, "hacker" teması yok. Düz yüzeyler, ince kenarlar. |
| Net bilgi hiyerarşisi | Sayfa başlığı → bölüm başlığı → kart etiketi → değer. Bir ekranda tek birincil eylem. |
| Renk anlam taşır | Mor = vurgu / birincil eylem. Yeşil/sarı/kırmızı/mavi yalnızca durum için. |
| Renk tek başına yetmez | Her durum rengi ikon veya metinle birlikte kullanılır (renk körlüğü). |
| Ölçülü hareket | Animasyonlar 120–180 ms, yalnızca durum değişimini anlatmak için. |
| Dürüstlük | Platformun desteklemediği özellik gizlenmez; "Desteklenmiyor" olarak gösterilir. |

## 2. Renk sistemi

Tek kaynak: `src/batcave/gui/themes/dark_theme.py` → `Palette`.
Hiçbir widget hex renk yazmaz; `tests/test_design.py` bunu denetler.

| Token | Değer | Kullanım |
|---|---|---|
| `bg_main` | #0B0D12 | Pencere / içerik zemini |
| `bg_sidebar` | #10131B | Sidebar, durum çubuğu |
| `bg_card` | #151925 | Kart, tablo, girdi zemini |
| `bg_elevated` | #1C2230 | Hover, açılır menü, tooltip, toast, ikincil buton |
| `border` / `border_strong` | #232A3A / #2E3648 | Kart kenarı / girdi ve tablo başlık kenarı (yüzey tonlarından türetildi) |
| `primary` | #8B5CF6 | Birincil buton, seçili öğe, odak, toggle açık |
| `primary_secondary` | #A78BFA | Odak çerçevesi, logo, "Batcave" vurgusu |
| `primary_hover` | #7C3AED | Vurgu hover tonu |
| `button_primary` / `_hover` | #7C3AED / #6D28D9 | Beyaz yazılı birincil buton zemini (AA 5.7:1) |
| `button_danger` / `_hover` | #DC2626 / #B91C1C | Beyaz yazılı tehlike butonu zemini (AA 4.8:1) |
| `primary_subtle` | mor %14 | Seçili satır / menü öğesi zemini |
| `text_primary` | #F3F4F6 | Ana metin |
| `text_secondary` | #9CA3AF | Açıklama, ikon varsayılanı |
| `text_muted` | #818997 | Kart etiketi, devre dışı metin, yardımcı metin (spesifikasyonda #6B7280; WCAG AA için açıldı, Design Phase 6) |
| `success` | #22C55E | Aktif, izin verildi, başarılı |
| `warning` | #F59E0B | Dikkat, yetki gerekiyor, kısmi destek |
| `danger` | #EF4444 | Engellendi, hata, geri alınamaz eylem |
| `info` | #38BDF8 | Bilgi, nötr bildirim |
| `*_subtle` | durum rengi %12 | Rozet zemini |

## 3. Tipografi

Font sırası: **Inter → Segoe UI → Noto Sans** (yedek: DejaVu Sans). Teknik değerler:
JetBrains Mono → Cascadia Mono → Consolas → Noto Sans Mono → DejaVu Sans Mono.
Fontlar pakete gömülmez; Windows'ta Segoe UI, Debian'da Noto Sans devreye girer.

| Rol (`Text(..., role)`) | Boyut / ağırlık | Kullanım |
|---|---|---|
| `page-title` | 22 px / 600 | Sayfa başlığı (header'da) |
| `section-title` | 16 px / 600 | Kart grubu, bölüm başlığı, modal başlığı |
| `card-title` | 11 px / 600, BÜYÜK HARF, muted | Kart etiketi |
| `metric` | 24 px / 600 | Kartlardaki sayı |
| `body` | 13 px / 400 | Varsayılan metin |
| `secondary` | 13 px / 400, secondary renk | Açıklamalar |
| `label` | 12 px / 500 | Form etiketleri |
| table | 12 px / 400 | Tablo içeriği |
| `caption` | 11 px, muted | Yardımcı metin, durum çubuğu |
| `mono` | 12 px monospace | IP, port, PID, CIDR, nft handle, executable yolu |

## 4. Ölçüler ve hareket

* **Spacing (4 px ölçeği):** 2 · 4 · 8 · 12 · 16 · 24 · 32. Sayfa kenar boşluğu 32/24, kart iç boşluğu 16, kartlar arası 16.
* **Radius:** 4 (checkbox, rozet) · 6 (buton, girdi) · 10 (kart, tablo).
* **Kontrol yüksekliği:** 34 px (buton, girdi, dropdown). Tablo satırı 36 px.
* **İkon:** 16 px (buton/menü içinde), 20 px (ikon butonu), 32 px (boş/hata durumları).
* **Pencere:** minimum 1000×650, varsayılan 1440×900. Sidebar 232 px, daraltılmış 64 px. Header 64 px.
* **Hareket:** hızlı 120 ms (toggle, hover), normal 180 ms (toast, modal). Başarı/bilgi toast'u 4 sn.

## 5. Bileşenler ve durumları

Hepsi `src/batcave/gui/components/` altında; görünüm yalnızca QSS'ten gelir.

| Bileşen | Sınıf | Default | Hover | Focus | Active / Pressed | Disabled | Error |
|---|---|---|---|---|---|---|---|
| Buton (primary) | `Button(v="primary")` | Mor zemin | Koyu mor | Açık mor kenar | Koyu mor + kenar | Elevated zemin, muted metin | – |
| Buton (secondary) | `Button(v="secondary")` | Elevated + kenar | Mor kenar | Açık mor kenar | Card zemin | Aynı disabled | – |
| Buton (ghost) | `Button(v="ghost")` | Şeffaf, secondary metin | Elevated zemin | Açık mor kenar | Card zemin | Muted metin | – |
| Buton (danger) | `Button(v="danger")` | Kırmızı | Koyu kırmızı | Açık mor kenar | Koyu kırmızı + kenar | Aynı disabled | – |
| İkon butonu | `IconButton` | Şeffaf, 34×34 | Elevated | Açık mor kenar | `checked`: mor %14 | Muted ikon | – |
| Girdi | `TextField` | Card zemin, güçlü kenar | Muted kenar | Mor kenar | – | Main zemin, muted | Kırmızı kenar + alt metin |
| Arama | `SearchBar` | Girdi + büyüteç + temizle | ″ | ″ | – | ″ | – |
| Dropdown | `Dropdown` | Girdi gibi; liste elevated | ″ | ″ | Seçili: mor %14 | ″ | Kırmızı kenar |
| Toggle | `ToggleSwitch` | Elevated iz | Topuz beyazlaşır | Açık mor kenar | Açık: mor iz, 120 ms kayma | Soluk | – |
| Checkbox | `Checkbox` | Card zemin kutu | Açık mor kenar | – | İşaretli: mor | Main zemin, muted metin | – |
| Sekme | `QTabWidget` (documentMode) | Secondary metin | Primary metin | – | Seçili: mor alt çizgi | Muted | – |
| Kart | `Card`, `StatCard`, `InfoCard` | Card zemin, kenar, r10 | `interactive`: güçlü kenar | – | – | – | – |
| Tablo | `DataTable` | Yatay ayraç, mono sütunlar | Satır elevated | – | Seçili satır mor %14 | – | – |
| Tooltip | QToolTip | Elevated, küçük metin | – | – | – | – | – |
| Durum göstergesi | `StatusIndicator` | İkon + metin, durum rengi | – | – | – | – | – |
| Rozet | `Badge` | %12 zemin + durum rengi metin | – | – | – | – | – |
| Toast | `ToastManager.show()` | Elevated + renkli sol şerit, sağ üst | – | – | Kapat butonu | – | Danger toast otomatik kapanmaz |
| Modal | `Dialog` | Başlık / gövde / alt bar, Esc kapatır | – | – | – | – | – |
| Onay modalı | `ConfirmDialog` | **Vazgeç varsayılan odak**; danger için kırmızı buton | – | – | – | `require_text` yazılana kadar onay kapalı | – |
| İlerleme | `ProgressBar`, `Spinner` | 6 px çubuk; belirsiz mod; dönen ikon | – | – | – | – | Çubuk `status` rengi alabilir |
| Boş / yükleniyor / hata | `StateMessage`, `StatefulView` | Ortalanmış ikon + başlık + açıklama + eylem | – | – | – | – | Kırmızı ikon + "Tekrar dene" |

## 6. İkon sistemi

* [Lucide](https://lucide.dev) (ISC lisansı, `resources/icons/LICENSE-lucide.txt`), 24 px ızgara, 2 px çizgi.
* `icon(name, status)` SVG'yi tema rengine boyar; normal / hover (active) / seçili / devre dışı tonları otomatik.
* Yalnızca anlam taşıyan yerlerde ikon kullanılır: menü, eylem butonları, durumlar. Dekoratif ikon yok.
* Yeni ikon: `lucide-static` paketinden SVG kopyalanır.

## 7. Etkileşim kuralları (genel)

* Kritik işlemler (kural silme/değiştirme/uygulama, tümünü kaldırma) her zaman `ConfirmDialog` ister. Toplu silmede `require_text`.
* Her yazma işleminin sonucu toast ile bildirilir: başarı (yeşil, 4 sn), hata (kırmızı, kalıcı + ayrıntı).
* Uzun işlemler arka planda çalışır; ilgili alan `StatefulView` ile "yükleniyor" durumuna geçer, buton devre dışı kalır.
* Arama anında filtreler; filtre sonucu boşsa "Eşleşme yok" boş durumu gösterilir.
* Tablo: tek tık seçer, çift tık ayrıntı/düzenleme açar, sütun başlığına tıklamak sıralar.

## 8. QSS tema mimarisi

```
gui/themes/
  dark_theme.py   Palette, Typography, Spacing, Radius, Sizes, Motion token'ları
  styles.qss      $token yer tutuculu tek stil sayfası
  fonts.py        Font sırasından ilk yüklü fontu seçer
  __init__.py     load_stylesheet() / apply_theme() / set_status() / qcolor()
```

* `styles.qss` `string.Template` ile doldurulur; eksik token varsa uygulama açılmaz (hata sessiz geçmez).
* Varyantlar dinamik özelliklerle seçilir: `variant`, `role`, `status`, `invalid`, `card`, `badge`, `toast`.
* Durum değişimi: `set_status(widget, Status.DANGER)` (özelliği değiştirip yeniden boyar).
* QSS'in ulaşamadığı yerler (QPainter, tablo hücresi) `qcolor()` ile yine token'ları okur.
* İleride açık tema eklemek için yeni bir `Palette` örneği yeterli.

## 9. Ana pencere (Design Phase 2)

```
+-----------+---------------------------------------------------------+
| [logo] Bc |  Sayfa başlığı                [● durum] | (zil 3) (👤) |  Header 64 px
|  MENU     |  Sayfa açıklaması                                       |
|  Dashboard+---------------------------------------------------------+
|  Rules    |                                                         |
|  ...      |   Main Content Area (kenar boşluğu 32/24, dikey kaydırma)|
|  ──────   |                                                         |
|  Settings |                                                         |
|  About    |                                                         |
|  [<<]     |                                                         |
+-----------+---------------------------------------------------------+
  232 / 64 px
```

**Sidebar** (`components/sidebar.py`)
* Üstte logo (mor tonlu kare içinde kalkan) + "Batcave / Firewall" yazısı.
* 6 ana sayfa üstte, Settings ve About ayraçla altta sabit. Her öğe ikon + metin, 38 px.
* Durumlar: varsayılan ikincil metin; hover kart zemini; **aktif: mor %14 zemin + 3 px mor sol şerit + mor ikon**; klavye odağı açık mor şerit (fare tıklaması odak çerçevesi bırakmaz).
* Daraltma: alttaki buton veya **Ctrl+B**; 232 → 64 px, 180 ms. Dar modda yalnızca ikonlar, adlar tooltip'te.
* Pencere 1180 px'ten darsa otomatik daralır, genişleyince geri açılır. Kullanıcı elle daralttıysa açılmaz.
* **Ctrl+1 … Ctrl+8** sayfalar arasında geçiş.

**Header** (`components/header.py`)
* Solda sayfa başlığı (16 px / 600) ve tek satır açıklama (breadcrumb yerine).
* Sağda sistem durumu çipi: ikon + metin (örn. "Linux nftables hazır", "Yönetici olarak çalışıyor"). Yalnızca yetki gerektirmeyen bilgiyle doldurulur; açılışta parola/UAC istemi çıkmaz.
* Bildirim zili + okunmamış sayısı rozeti; tıklayınca bildirim paneli (okunmamışlar mor sol şeritli, "Tümünü okundu say", boşsa boş durum).
* Kullanıcı menüsü: platform ve yetki bilgisi, Ayarlar, Hakkında.

**Main Content Area** (`components/content.py`)
* Her sayfa kendi kaydırma alanında; 1000×650'de içerik kesilmez, kayar.
* Sayfa geçişi 120 ms opaklık geçişi; bitince efekt kaldırılır (tablo performansı etkilenmez).
* Sayfa başlığı artık header'da; sayfalar yalnızca içerik çizer (`pages/common.Page`).

**Bildirimler**: `NotificationCenter` tek kaynak. `notify()` hem zil listesine ekler hem toast gösterir.

**Windows / Linux tutarlılığı**
* Yerel stil yerine her iki platformda **Fusion** + aynı QSS: kenarlar, kaydırma çubukları, açılır listeler aynı.
* HiDPI ölçekleme `PassThrough` (Windows %125/%150 ve Linux kesirli ölçekte bulanıklık/yuvarlama farkı olmaz).
* Font sırası (Inter → Segoe UI → Noto Sans) ve ikonlar SVG olduğundan her DPI'da keskin.
* Varsayılan pencere 1440×900, ekrandan büyükse ekranın %92'si.

Ekran görüntüleri: `docs/design/main_window_1440.png`, `main_window_1000.png`,
`main_window_dashboard.png`, `notifications_panel.png`.

## 10. Dashboard (Design Phase 3)

```
Geniş (içerik ≥ 1100 px)                         Dar (< 1100 px)
[Firewall][Aktif bağl.][Engellenen][İzin]        [Firewall   ][Aktif bağl.]
[Ağ trafiği (8/12)          ][Kural özeti(4)]    [Engellenen ][İzin       ]
[Son güvenlik olayları (8/12)][Sistem bilgisi]   [Ağ trafiği (tam genişlik) ]
                                                 [Kural özeti][Sistem bilg.]
                                                 [Son olaylar][            ]
```

| Bileşen | İçerik ve durumlar |
|---|---|
| **Firewall durumu** | Kalkan ikonu + "Aktif" (yeşil) / "Pasif" (kırmızı) + profil özeti. "Kontrol edilmedi" (Linux'ta okumak parola ister, açılışta sorulmaz), "Kontrol ediliyor…", "Okunamadı" (sarı, sebep alt satırda). Sağ üstte **Kontrol et**. Bu ekranda firewall'u açıp kapatan bir kontrol yoktur; durum değişiklikleri ileride yalnızca onay penceresiyle yapılacak. |
| **Aktif bağlantı** | Kurulmuş TCP bağlantı sayısı (5 sn'de bir, arka planda). |
| **Engellenen / İzin verilen** | Bugünkü sayılar; engellenen > 0 ise kırmızı. Ölçülmüyorsa "–" ve sebebi ("Olay kaydı Phase 6'da"); sahte sayı gösterilmez. |
| **Ağ trafiği** | pyqtgraph; indirme mor dolgulu, yükleme mavi. Anlık hızlar monospace lejantta, toplamlar tooltip'te. "Son 1 / 5 dakika". Saniyede 1 örnek, 300 sn halka tampon, sayfa görünmezken örnekleme durur. Fare ile zoom/kaydırma kapalı. |
| **Kural özeti** | Toplam kural, izin/engel oran çubuğu + rozetler, Batcave kuralları, etkin/devre dışı, gelen/giden. "Kuralları yönet" → Firewall Rules. Okunmadıysa boş durum. |
| **Son güvenlik olayları** | 6 satır: durum ikonu, başlık, kaynak → hedef + protokol (monospace), kategori rozeti, göreli zaman. "Tümünü gör" → Security Events. Boş/yükleniyor/hata durumları. |
| **Sistem bilgisi** | OS, çekirdek, altyapı, uygulama yetkisi, yetki yükseltme yöntemi, Python; platform yetenekleri Var/Kısmen/Yok rozetleriyle (not tooltip'te); "Yetki yükseltmeyi test et". |

**Veri sağlayıcılar** (`gui/data/dashboard.py`): Dashboard yalnızca `DashboardProvider` arayüzünü bilir.
* `DemoDashboardProvider`: tamamen örnek veri ve yapay trafik (sisteme çağrı yok).
* `LiveDashboardProvider`: mevcut `FirewallManager` ve psutil'den **yalnızca okur**; backend koduna ekleme yapılmadı. Engellenen/izin verilen sayaçları ve olaylar Phase 6 (loglama) ile bağlanacak.

Firewall durumu okununca header'daki durum çipi de "Firewall aktif / pasif" olarak güncellenir.

Ekran görüntüleri: `docs/design/dashboard_1440.png`, `dashboard_1000_full.png`.

## 11. PySide6 uygulama planı

| Tasarım aşaması | Kapsam | Dosyalar |
|---|---|---|
| **1. Design System** ✓ | Token'lar, QSS, ikonlar, bileşenler, galeri | `themes/`, `components/`, `icons.py`, `gallery.py` |
| **2. Main Window** ✓ | Daraltılabilir ikonlu sidebar, header (başlık, açıklama, sistem durumu, bildirimler, ayarlar), içerik alanı | `components/sidebar.py`, `components/header.py`, `main_window.py` |
| **3. Dashboard** ✓ | Durum kartları, trafik grafiği, son olaylar, kural özeti, sistem bilgisi | `pages/dashboard.py` |
| **4. Application Pages** ✓ | Diğer 7 sayfa (kural formu modalı dahil), örnek verilerle | `pages/*.py`, `data/*.py` |
| **5. Component Integration** ✓ | Sayfalar arası veri tutarlılığı, ortak kısayollar, logo, uyumluluk kalıntılarının temizlenmesi | `main_window.py`, `branding.py`, `pages/dashboard.py` |
| **6. UI Testing** ✓ | 1000×650 / 1440×900 / büyük ekran görünümleri, pytest-qt testleri | `tests/` |

Önerilen klasör yapısına uyum: `sidebar.py` `components/` altına taşındı,
`pages/rules.py` Aşama 4'te `pages/firewall_rules.py` oldu. Backend koduna dokunulmayacak.
Sayfalar, backend olmadan da test edilebilmesi için örnek veri sağlayıcılarıyla çalışacak.

## 12. Uygulama sayfaları (Design Phase 4)

Ekran görüntüleri: `docs/design/pages/`.

### Ortak sayfa kalıbı

```
[ Banner: platform sınırı / kapsam notu (gerekirse) ]
[ Toolbar: arama (esner) | filtre açılır listeleri ........ | yenile | birincil eylem ]
[ (Firewall Rules) Seçim çubuğu: rozet + ad .......... Düzenle | Etkinleştir | Sil ]
[ DataTable (StatefulView: yükleniyor / boş / hata) ] [ DetailPanel 320 px ]
[ Alt bilgi: "N gösteriliyor · toplam M ..." ]
```

| Yeni bileşen | Dosya | Not |
|---|---|---|
| `Toolbar` | `components/toolbar.py` | Sol grup esner, sağ grup eylemler |
| `SegmentedControl` | `components/toolbar.py` | Gelen/Giden, İzin ver/Engelle; seçili: mor %14 + mor kenar |
| `ChipGroup` | `components/toolbar.py` | Olay kategorileri, sayaçlı ("Engellenen 56") |
| `Banner` | `components/panels.py` | Kalıcı bilgi/uyarı; toast'tan farkı: kaybolmaz |
| `DetailPanel` | `components/panels.py` | Satır seçilince açılır, ✕ ile kapanır; uzun yollar alt satıra kırılır |
| `DataTable` (genişletildi) | `components/tables.py` | Sayısal doğal sıralama, satır anahtarı ile seçim koruma, hücre ikonu, en az 180 px genişleyen sütun (yer yoksa yatay kaydırma) |

Veriler `gui/data/` altındaki sağlayıcılardan gelir (`PageProviders`). Demo sağlayıcılar
sisteme hiçbir yazma yapmaz; canlı sağlayıcılar mevcut servisleri **yalnızca okur**,
kural yazma işlemleri mevcut `RuleManager` üzerinden geçer (backend değişmedi).

### Sayfalar

| Sayfa | İçerik | Güvenlik / dürüstlük kuralları |
|---|---|---|
| Firewall Rules | Kural adı, Yön, Eylem, Protokol, Kaynak, Hedef, Port, Durum; arama + 4 filtre + sıralama; ekle / düzenle / kopyala / etkinleştir-devre dışı / sil; sağ tık menüsü, çift tık | Sistem kuralları kilit ikonlu ve salt-okunur. Her yazma işleminden önce onay (İptal varsayılan). Bağlantıyı kesebilecek kurallarda (tüm trafiği engelleme, SSH/RDP/VNC/WinRM portu) formda uyarı bandı + kırmızı onay. Linux'ta kurallar kendiliğinden okunmaz (parola istemi) ve devre dışı bırakma kapalı (nftables'ta yok). |
| Kural formu | Ad, yön/eylem segmentleri, protokol, kaynak/hedef IP, yerel/uzak port (mono), uygulama yolu, açıklama, etkin anahtarı | Alanlar `core.validation` ile canlı doğrulanır (backend ile aynı kurallar); form geçersizken Kaydet kapalı. Desteklenmeyen alanlar gizlenmez, nedeniyle birlikte kapalı gösterilir. |
| Active Connections | Süreç, PID, Yerel adres, Uzak adres, Protokol, Durum; protokol/durum filtresi; otomatik yenileme (Ayarlar'daki aralık, yalnızca sayfa görünürken) | Salt-okunur. Gizli süreç sayısı açıkça belirtilir (uygulama bilerek yetkisiz çalışır). Ayrıntı panelinden "engelleme kuralı" yalnızca **taslak** açar; uygulamak için form + onay gerekir. |
| Application Control | İkon, ad, çalıştırılabilir yol, ağ erişimi, kural bilgisi, bağlantı sayısı | Linux: "Bu platformda desteklenmiyor" bandı, eylemler kapalı. Windows canlı: salt-okunur önizleme (değiştirme ürün Phase 5). Engelleme/kaldırma kırmızı onay ister. |
| Security Events | Kategori çipleri (Engellenen / İzin verilen / Uyarı / Sistem olayı / Kural değişikliği), tarih aralığı (1 saat, 24 saat, 7 gün, tümü, özel), arama, ayrıntı, CSV | CSV: UTF-8 BOM (Excel uyumlu), formül enjeksiyonuna karşı `= + - @` ile başlayan hücreler etkisizleştirilir, atomik yazma. Canlıda yalnızca uygulamanın kendi olay kaydı okunur; bağlantı olayları ürün Phase 6. |
| Network Monitor | Arayüz seçimi + durum rozeti, yükleme/indirme hızı, toplam yüklenen/indirilen (açılıştan beri + bu oturum), 300 px trafik grafiği, arayüz tablosu | Salt-okunur (psutil). Sayfa gizliyken örnekleme ve yenileme durur. |
| Settings | 7 kategori (Genel, Görünüm, Bildirimler, Ağ izleme, Kayıtlar, Güvenlik, Başlangıç); kaydedilmemiş değişiklik durumu; Kaydet / Vazgeç / Varsayılanlara dön | Yalnızca `SettingsManager`'ın doğruladığı anahtarlar düzenlenir; diğerleri nedeni yazılı rozetle kapalı ("Sonraki sürümde", "Güvenlik ilkesi gereği kapatılamaz"). Geçersiz değer kaydedilmez, hata bildirilir. |
| About | Logo, sürüm rozeti, proje açıklaması, geliştirici / GitHub / lisans, çalışma ortamı sürümleri, üçüncü taraf lisansları | Bilgiler yalnızca `PROJECT_INFO`'dan gelir; boş alan "Belirtilmedi" gösterir, adres yoksa GitHub butonu kapalıdır. |

## 13. Bileşen entegrasyonu (Design Phase 5)

### Logo

* Kullanıcının verdiği yarasa logosu kullanılır; **rengi değiştirilmez**, arayüz içinde zeminsiz çizilir.
* Kaynak: `docs/design/logo/batcave-logo-source.png`. Varlıklar `scripts/make_logo_assets.py` ile üretilir:
  `gui/resources/branding/batcave-logo.png` (şeffaf yarasa) ve `batcave-icon.png` (512 px kare, koyu zemin).
* Kullanıldığı yerler: kenar çubuğu (`LogoMark`, daraltılmış menüde ortalı), About sayfası (150 px), pencere ve görev çubuğu ikonu, bileşen galerisi.

### Sayfalar arası veri akışı

| Olay | Etki |
|---|---|
| Firewall Rules kuralları okudu veya değiştirdi | Dashboard kural özeti ve firewall kartı ile header durum rozeti aynı veriyle güncellenir (Linux'ta ikinci parola istemi açılmaz). |
| Kural eklendi / güncellendi / silindi / etkinleştirildi | Security Events kaydına "Kural değişikliği" olayı yazılır; Dashboard "son olaylar" yenilenir. |
| Dashboard "son olaylar" ve "Engellenen / İzin verilen (bugün)" | Security Events ile **aynı kaynaktan** gelir; iki ekranda farklı sayı görünmez. |
| Active Connections → "engelleme kuralı" | Firewall Rules sayfası açılır, kural formu taslakla dolar; uygulamak için onay gerekir. |
| Ayarlar → yenileme sıklığı kaydedildi | Active Connections otomatik yenileme ve Dashboard sayaçları yeni aralığı kullanır. |
| Her yazma işlemi | Toast + bildirim merkezi (sayfaların `notify` sinyali tek noktada toplanır). |

### Klavye kısayolları

| Kısayol | İşlev |
|---|---|
| Ctrl+1 … Ctrl+8 | Sayfalar arası geçiş |
| Ctrl+B | Menüyü daralt / genişlet |
| Ctrl+F | Geçerli sayfanın arama kutusuna odaklan |
| F5 / Ctrl+R | Geçerli sayfayı yenile |
| Ctrl+N | Yeni kural formu |
| Delete | Kural tablosu odaktayken seçili kuralı sil (her zaman onay ister) |
| Esc | Açık ayrıntı panelini kapat |

Butonların ipuçları kısayolu gösterir ("Yenile (F5)", "Yeni kural (Ctrl+N)").

### Temizlik

* `pages/rules.py`, `PlaceholderPage`, `Card = InfoCard` takma adı ve `MainWindow.stack` kaldırıldı.
* Bileşen galerisine sayfa kontrolleri (Toolbar, SegmentedControl, ChipGroup, Banner, DetailPanel) ve logo bölümü eklendi.

## 14. UI testleri (Design Phase 6)

Bu aşamada backend koduna dokunulmadı. Tüm testler demo veri sağlayıcılarıyla, gerçek
firewall yapılandırmasına erişmeden çalışır (`QT_QPA_PLATFORM=offscreen`).

### Kapsam

| Alan | Nasıl test edildi | Dosya |
|---|---|---|
| Ekran boyutları | 8 sayfa × 1000×650, 1440×900, 1920×1080, 2560×1440 × Windows/Linux görünümü (64 ekran görüntüsü) ve 2× HiDPI | `docs/design/testing/` |
| Kesilme / taşma | Her sayfa, her boyutta: buton, açılır liste ve etiket metni sığıyor mu, yatay kaydırma gerekiyor mu | `tests/test_ui_layout.py` |
| Duyarlı davranış | 1180 px altında sidebar otomatik daralır; dar pencerede araç çubuğu filtreleri ikinci satıra iner; geniş ekranda Settings/About okunabilir genişlikte ortalanır | `tests/test_ui_layout.py` |
| Erişilebilirlik | WCAG AA kontrastı (token'lardan hesaplanır), ikon butonlarında erişilebilir ad ve ipucu, Tab ile kural sayfası kontrollerine erişim, açılışta odağın menüde durmaması | `tests/test_ui_layout.py` |
| Durumlar | Yükleniyor, boş, hata (bağlantılar, olaylar, uygulamalar, monitör), olay kaydı hatasında bildirim | `tests/test_ui_states_perf.py` |
| Performans | 3000 satırlık bağlantı tablosu, 10.000 olaylık kayıt, grafik çizimi, gizli sayfada zamanlayıcıların durması | `tests/test_ui_states_perf.py` |

### Bulunan sorunlar ve düzeltmeler

1. **1000 px'te kural araç çubuğu taşıyordu**: açılır listeler kesiliyor, "Kural ekle" butonu
   görünmüyordu. `Toolbar` duyarlı hale getirildi (`add_filter`); yer yetmediğinde filtreler
   ikinci satıra iner. Tüm sayfalar bu yapıyı kullanır.
2. **2560 px'te Settings ve About çok geniş yayılıyordu**: `Page.READABLE_WIDTH = 1280` ve
   `limit_width()` eklendi, içerik ortalanır.
3. **Kontrast** (kullanıcı onayıyla palet ayarı):

   | Çift | Önce | Sonra |
   |---|---|---|
   | `text_muted` / kart | 3.63 (#6B7280) | 4.98 (#818997) |
   | `text_muted` / yükseltilmiş yüzey | — | 4.51 |
   | Beyaz / birincil buton | 4.23 (#8B5CF6) | 5.70 (#7C3AED) |
   | Beyaz / tehlike butonu | 3.76 (#EF4444) | 4.83 (#DC2626) |

   Vurgu rengi `primary` (#8B5CF6) seçili öğe, odak ve grafiklerde aynen kalır.
4. **10.000 olaylık kayıt 11,5 sn'de yükleniyordu**: her satır için SVG ikon yeniden
   çiziliyordu. `icons.icon()` önbelleğe alındı; yükleme 0,7 sn, filtre 0,18 sn.
5. **Açılışta iki menü öğesi seçili görünüyordu**: klavye odağı ilk menü öğesine düşüyor ve
   odak çizgisi seçim gibi görünüyordu. Açılış odağı içerik alanına verildi; Tab ile gezinme
   değişmedi.

### Ölçülen performans (offscreen, bu ortam)

| Senaryo | Süre | Sınır |
|---|---|---|
| 3000 bağlantı tabloya doldurma / arama | 0,27 sn / 0,06 sn | 2 sn / 1 sn |
| 10.000 olay yükleme / kategori filtresi | 0,71 sn / 0,18 sn | 3 sn / 1,5 sn |
| Trafik grafiği tek güncelleme | 0,26 ms | 10 ms |

### Ekran görüntüleri

* `testing/windows_1000_all_pages.png`: en küçük boyutta tüm sayfalar.
* `testing/linux_2560_all_pages.png`: büyük ekranda tüm sayfalar.
* `testing/rules_1000_toolbar_wrap.png`, `testing/rules_1440_palette.png`,
  `testing/settings_2560_readable_width.png`.

### Bilinen sınırlar

* Ekran görüntüleri offscreen çizimle alınır; gerçek Windows ve Debian masaüstünde yazı tipi
  oluşturma (ClearType / FreeType) küçük farklar gösterebilir. Elle bir kontrol önerilir.
* Ekran okuyucu (NVDA, Orca) ile test bu ortamda yapılamadı.

## Açık konular

* Grafik kütüphanesi: **pyqtgraph** (eklendi, `pyqtgraph>=0.13`).
* Arayüz dili: menüler spesifikasyondaki gibi İngilizce, açıklamalar Türkçe. Kullanıcı isteğiyle (2026-12-10) tüm arayüz metinleri Türkçe karakterlerle yazılır. Büyük harf, arama ve sıralama `gui/text.py` üzerinden Türkçe kurallara uyar (`tr_upper`, `search_key`, `sort_key`); arama Türkçe karakter duyarsızdır ("guvenlik" yazınca "Güvenlik" bulunur). `tests/test_turkish_text.py` ASCII yazılmış Türkçe kelimelerin geri gelmesini engeller.
* About bilgileri kullanıcıdan alındı: geliştirici Özer Işıkhan, https://github.com/sylonx/batcave, MIT lisansı.
