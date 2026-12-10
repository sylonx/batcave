# Phase 3: Firewall kural yönetimi — rapor

Tarih: 2026-12-10

## Çalışan özellikler

- Kural ekleme, düzenleme, kopyalama, silme (Firewall Rules sayfası, `batcave-cli`).
- IP engelleme/izin, port filtreleme (yerel ve uzak), TCP/UDP/ICMP/tümü, gelen/giden,
  kaynak ve hedef IP veya CIDR, kural açıklaması.
- Her kural ad, açıklama, protokol, port, IP, yön, durum ve süre tutar; tanımlar SQLite
  `managed_rules` tablosunda (migration v2) parametreli sorgularla saklanır.
- Devre dışı bırakma ve yeniden etkinleştirme (Windows: `Enabled=false`; Linux: kural nft'den
  kaldırılır, tanım saklanır, aynı kimlikle geri eklenir).
- Kalıcı / geçici kural (geçici = yeniden başlatmaya kadar).
  - Linux: `batcave-restore.service` açılışta yalnızca `inet batcave` tablosunu ve kalıcı kuralları yükler.
    Açılışta Python çalışmaz; servis yalnızca güvenilir dizindeki `nft -j -f /var/lib/batcave/permanent-rules.json` çalıştırır.
  - Windows: `\Batcave\RemoveTemporaryRules` görevi açılışta yalnızca `Batcave` grubundaki ve adı
    `[bcv:<id>:t]` ile biten kuralları siler.
  - Servis/görev ilk gerektiğinde, onay penceresinde açıklanarak kurulur; Ayarlar > Başlangıç'tan kaldırılır.
- Senkron durumu: firewall'da olmayan Batcave kuralı "Firewall'da yok" olarak işaretlenir,
  "Yeniden uygula" ile geri eklenir. Yeniden başlatma sonrası kaybolan geçici kurallar depodan düşülür.
- Açılış adımı başarısız olursa kural yine uygulanır, hata kullanıcıya bildirilir (sessizce yutulmaz).
- Bağlantılar sayfasındaki "Uzak adres için engelleme kuralı..." düğmesi yeni kural taslağı açar.

## Güvenlik

- Sistem kurallarına ve diğer nft tablolarına dokunulmaz; sistem kuralları salt-okunurdur.
- Shell kullanılmaz; tüm alt süreçler argüman listesiyle çağrılır. IP/port/ad doğrulanır, yardımcı süreç yeniden doğrular.
- Her yazma işlemi onay ister; uzak erişimi kesebilecek kurallar uyarı ile gösterilir.

## Testler

- 283 birim/arayüz testi (mock backend, sahte COM, geçici dizinler), ruff ve mypy --strict temiz.
- 4 gerçek nft testi izole ağ namespace'inde (`unshare --net`): aynı kimlikle yeniden ekleme,
  geri yükleme belgesinin gerçek nft ile yüklenmesi (tablo varken ve yokken), yalnızca kalıcı kuralların
  geri gelmesi, sistem tablosunun değişmemesi.
- Servis dosyası `systemd-analyze verify` ile doğrulandı.

## Sınırlamalar

- Windows kodu (COM, UAC, Görev Zamanlayıcı) gerçek Windows'ta denenmedi.
- Açılış servisi/görevi gerçek bir yeniden başlatmada denenmedi.
- Linux'ta kural adı ':' içeremez; kural başına tek kaynak ve tek hedef adresi.

## Ekran görüntüleri

`linux_*.png`, `windows_*.png`: kural listesi, kural penceresi, onay penceresi, Ayarlar > Başlangıç.
