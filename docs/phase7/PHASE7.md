# Phase 7: Dashboard ve arayüz

## Spesifikasyona göre durum

| İstek | Durum |
|---|---|
| Firewall aktif/pasif | Var. "Kontrol et" ile yeniden okunur; okunamazsa "Okunamadı" yazar. |
| İşletim sistemi bilgisi | Var (Sistem bilgisi kartı: OS, çekirdek, altyapı, yetki, platform yetenekleri). |
| Aktif bağlantı sayısı | Var (kurulmuş TCP bağlantıları, psutil). |
| Engellenen / izin verilen | Var. Bugünün olayları olay kaydından SQL ile sayılır (`LogManager.count_since`). |
| Son güvenlik olayları | Var (son 6 olay, "Tümünü gör" Security Events'e gider). |
| Kural özeti | Var (toplam, izin/engel, Batcave kuralları, etkin/devre dışı, gelen/giden). |
| Trafik istatistikleri | Var (indirme/yükleme, 1/5 dakika grafiği, pyqtgraph). |
| Sol menü (8 öğe) | Var: Dashboard, Firewall Rules, Active Connections, Application Control, Security Events, Network Monitor, Settings, About. |
| Koyu tema, mor/gri/siyah, gereksiz animasyon yok, tutarlı ikonlar | Var (Design aşamasında yapıldı). |

## Bu aşamada eklenenler

- Dashboard sayaçları artık Security Events ile aynı kaynaktan okunur. Eskiden tüm olay
  listesi belleğe alınıp sayılıyordu; şimdi tek SQL sorgusu (`count_since`).
- Olay saklama süresi ayarı (`log_retention_days`, 1-365 gün, varsayılan 30). Eski olaylar
  açılışta ve ayar kaydedilince silinir (`LogManager.prune`). Silme hatası bildirim olarak gösterilir.
- Kullanılmayan "İzin verilen bağlantıları da kaydet" ayarı kaldırıldı (Linux'ta kayıt kural
  bazında seçiliyor, Windows'ta profil günlüğü ayrı onayla açılıyor).
- Eski "Phase 6 ile gelecek" yazıları ve yorumları güncellendi.

## Geri bildirimle yapılan düzeltmeler

- **Sistem kuralları "Herhangi" görünüyordu (Linux).** Ayrıştırıcı artık sistem kurallarındaki
  protokolü (TCP, UDP, ICMP...), kaynak/hedef IP'yi, portları, ağ arayüzünü (`iifname`/`oifname`,
  "hariç" eşleşmeleri dahil) okuyor. Eylem sütunu `jump/goto` için "Zincir: <ad>", `return` için
  "Geri dön", NAT için "NAT (maskeleme)" / "Hedef NAT" gösteriyor. iptables-nft (Docker)
  hedefleri de tanınıyor. Yön, zincirin hook'undan gelir; `jump` ile çağrılan zincirler
  çağıran zincirin yönünü devralır (FORWARD -> "Yönlendirme"). Gerçekten kısıt olmayan alanlar
  "Herhangi"/"Tümü" kalır. Test verisi: gerçek iptables-nft çıktısı (`tests/data/docker_iptables_nft.json`).
- Salt-okunur sistem kuralı penceresinde kuralın özeti (yön, eylem, protokol, kaynak, hedef, port) gösteriliyor.
- **Menü ve sayfa başlıkları Türkçe:** Genel Bakış, Firewall Kuralları, Aktif Bağlantılar,
  Uygulama Denetimi, Güvenlik Olayları, Ağ İzleme, Ayarlar, Hakkında. Windows profil adları da
  Türkçe (Etki alanı / Özel / Ortak). İngilizce dil seçeneği en sona bırakıldı.
- Tablolar yeni veriye göre sütunları yeniden boyutlandırır (kullanıcı elle değiştirene kadar)
  ve yatay kaydırma çubuğu çıkarmadan görünür alana sığar; kırpılan metnin tamamı ipucunda.

## Testler

- `tests/test_phase7.py`: sistem kuralı ayrıştırma (Docker), Türkçe menü, tablo boyutlandırma, saklama süresi (silme, geçersiz değer), kategori sayımı, yerel saat ile
  sayım, ayar doğrulama ve kaydetme, ayar kaydedilince saklamanın uygulanması ve hata bildirimi.
- Toplam: 356 test geçti, 5 test yalnızca izole ağ namespace'inde çalışır (orada da geçti).
- `ruff` ve `mypy --strict` temiz.

## Ekran görüntüleri

- `linux_dashboard_1440.png`
- `windows_dashboard_1000.png`
- `linux_rules_system_1440.png` (Docker kurallarıyla sistem kuralları)

## Sınırlamalar

- Sayaçlar yalnızca kayda geçen olayları sayar: Linux'ta "kaydet" seçili Batcave kuralları,
  Windows'ta açılmışsa profil günlüğü. Bu, tüm sistem trafiğinin sayımı değildir.
- Ayarlar sayfasındaki "Sonraki sürümde" işaretli seçenekler henüz çalışmaz ve
  düzenlenemez olarak gösterilir.
