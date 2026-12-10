# Phase 4, 5 ve 6 — rapor

Tarih: 2026-12-10 · 336 birim/arayüz testi + 5 gerçek nft testi (izole ağ namespace'i), ruff ve mypy --strict temiz.

## Phase 4: Bağlantı izleme

**Çalışanlar**
- `services/connection_monitor.py` (`ConnectionMonitor`): psutil ile aktif TCP/UDP bağlantıları; GUI'den bağımsız.
- Active Connections sayfasında ayrı sütunlar: Süreç, PID, Protokol, Durum, Yerel IP, Yerel port, Uzak IP, Uzak port.
- Filtreler: protokol, durum, IP sürümü (IPv4/IPv6); arama: süreç, IP, port, PID, durum.
- Sıralama sayısaldır: port ve PID sayı olarak, IP'ler adres değeriyle (10.0.0.2 < 10.0.0.10); boş değerler sona.
- Seçim ve sıralama otomatik yenilemede korunur. Veri arka plan iş parçacığında okunur; GUI donmaz, üst üste okuma başlatılmaz. Değişiklik yoksa tablo yeniden kurulmaz.
- IPv4-mapped IPv6 adresleri (`::ffff:1.2.3.4`) IPv4 olarak gösterilir; engelleme kuralı taslağı da doğru adresle açılır.
- Süreç adı okunamayan bağlantılar "(gizli)" olarak gösterilir ve sayısı bildirilir (uydurulmaz).

**Sınırlar:** Yetkisiz kullanıcıda diğer kullanıcılara/sisteme ait süreçlerin adı işletim sistemince gizlenir. Batcave bilerek yetkisiz çalışır.

## Phase 5: Uygulama kontrolü

**Çalışanlar**
- `services/app_control.py` (`ApplicationControl`): çalışan tüm uygulamalar (çalıştırılabilir dosya yolu, süreç sayısı, bağlantı sayısı) + program yolu içeren kurallar.
- Filtreler: tüm/çalışan/ağ kullanan/kuralı olan uygulamalar; erişim durumu (izinli/engelli/kural yok).
- **Windows:** İzin ver / Engelle / Kuralı kaldır. Her işlem uygulamanın yoluna bağlı iki Batcave kuralı (gelen + giden) oluşturur, eski Batcave kurallarını değiştirir. Hepsi **tek UAC onayıyla** tek yetkili çağrıda yapılır (`windows.apply_batch`): önce silinecekler doğrulanır, yeni kurallar eklenir (hata olursa geri alınır), en son eski kurallar silinir.
- Sistem kurallarına dokunulmaz. Sistemde aynı uygulamayı engelleyen başka bir kural varsa, Windows'ta engellemenin öncelikli olduğu kullanıcıya söylenir.
- Uzak erişim (sshd, RDP, TeamViewer, AnyDesk, VPN vb.) veya kritik sistem süreci (svchost, lsass vb.) engellenecekse onay penceresinde ayrıca uyarılır. İzin vermenin gelen bağlantıları da kapsadığı açıklanır.
- Değişiklik Security Events'e "Uygulama olayı" olarak yazılır; Firewall Rules listesi yenilenir.
- **Linux:** nftables bir paketin hangi programdan geldiğini bilemez. Uygulama bazlı izin/engelleme **desteklenmiyor** ve sayfa bunu açıkça söylüyor; liste yalnızca bilgi amaçlı, düğmeler kapalı. (cgroup/kullanıcı eşleşmesi program bazlı filtre olmadığı için sunulmadı.)

**Sınırlar:** Windows tarafı sahte COM nesneleriyle test edildi, gerçek Windows'ta denenmedi.

## Phase 6: Kayıtlar ve güvenlik olayları

**Çalışanlar**
- 6 kategori: Engellenen bağlantılar, İzin verilen bağlantılar, Kural değişiklikleri, Firewall durumu, Uygulama olayları, Sistem olayları.
- Olay sütunları: Zaman, Kategori, İşlem, Kaynak IP, Hedef IP, Port, Protokol, İlgili kural (ayrıntı panelinde süreç ve açıklama).
- Arama (tüm alanlarda), kategori çipleri, zaman aralığı (1 saat / 24 saat / 7 gün / tümü / özel), CSV dışa aktarma (UTF-8 BOM, Excel uyumlu, formül enjeksiyonuna karşı korumalı).
- Veritabanı şeması v3 (eski olaylar korunur): olay ayrıntıları, tekrar önleme (`fingerprint`), içe aktarma konumu. En fazla 200.000 olay tutulur.
- Kaydedilen olaylar: kural ekleme/düzenleme/silme, firewall aktif↔pasif geçişi, uygulama erişimi değişikliği, açılış servisi kurulumu, uygulama başlangıç/kapanış, Windows günlük ayarı değişikliği.
- **Engellenen/izin verilen bağlantılar gerçek günlükten gelir:**
  - **Linux:** Kural penceresinde "Eşleşen bağlantıları kaydet" (veya `batcave-cli add --log`). Batcave, kuralın hemen önüne kararsız bir eşlikçi kural ekler: aynı eşleşmeler + yalnızca yeni bağlantılar + saniyede en fazla 10 kayıt + `log prefix "BCV:<id>:<A|B>"`. Hız sınırı yalnızca kaydı etkiler, kuralın kararını değil. Kayıtlar journald'dan `journalctl -k -o json` ile (sabit argümanlar, shell yok) okunur ve kural adıyla eşleştirilir. Kullanıcı `adm`/`systemd-journal` grubundaysa sayfa açılınca otomatik alınır; değilse "Günlüğü al (yetki istenir)" düğmesi pkexec ile okur.
  - **Windows:** pfirewall.log (profil bazında, kural adı yok). "Günlüğü aç..." onay penceresinden sonra yalnızca engellenen bağlantı kaydını açar (`netsh advfirewall`, sabit argümanlar; kurallar ve profiller değişmez). Okumak yönetici onayı ister ("Günlüğü al").
  - Kaynak yoksa bu olaylar üretilmez; sayfa bunu söyler.

**Sınırlar**
- Linux kaydı yalnızca Batcave kurallarının eşleşmelerini gösterir; diğer tabloların (ör. firewalld) düşürdüğü paketler görünmez.
- Windows günlüğü kural adı içermez; "İlgili kural" boş kalır. Windows günlük okuma/açma gerçek Windows'ta denenmedi.
- Kernel kaydının gerçek journald ile uçtan uca testi bu ortamda yapılamadı (namespace'te kernel günlüğü kapalı); nft kuralı gerçek nft ile, ayrıştırma örnek satırlarla test edildi.

## Bulunup düzeltilen hatalar
- Araç çubuğu, filtrelerin `setMinimumWidth` değerini hesaba katmıyordu; 1000 px pencerede filtreler sıkışıyordu.
- Ayrıntı panelinde orta uzunluktaki Windows yolları anlamsız yerden kırılıp kesiliyordu (artık piksel ölçüsüyle karar veriliyor).
- Uzak erişim uyarısı port aralıklarını (ör. 20-30 içindeki 22) görmüyordu ve UDP 22 için yanlış SSH uyarısı veriyordu.

## Ekran görüntüleri
Bu klasördeki `*_connections_*.png`, `*_applications.png`, `windows_app_block_confirm.png`, `*_events_*.png`, `linux_rule_dialog_log.png`.
