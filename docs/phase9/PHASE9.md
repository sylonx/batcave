# Phase 9 — Testler

Tüm testler sahte (mock) backend'lerle veya izole ağ namespace'inde çalışır.
Hiçbir test gerçek sistem firewall yapılandırmasını değiştirmez:

- nft çağrıları sahte `runner` ile yakalanır; gerçek nft yalnızca `unshare --net` ile açılan
  boş, geçici bir ağ namespace'inde çalışır.
- Windows Firewall COM nesneleri sahte `FakePolicy` / `FakeComRule` ile taklit edilir.
- Tam sistem yedeği (nft list ruleset / netsh export) testlerde otomatik olarak sahteyle
  değiştirilir (`conftest._no_real_system_backup`).
- Gerçek Windows testleri yalnızca OKUR; yazma yapmaz.

## Sonuç (2026-12-10)

| Kontrol | Sonuç |
|---|---|
| Tüm testler (Linux konteyner) | 539 geçti, 12 atlandı (6 integration + 6 windows_real) |
| Gerçek nft, izole namespace | 6 geçti |
| Kod kapsamı | %93 (cli %95, app %90, helper %86) |
| ruff | temiz |
| mypy --strict (Linux ve `--platform win32`) | temiz, 100 dosya |
| Açık kaynak uyarısı (ResourceWarning) | yok; artık test hatası sayılıyor |

## Test matrisi

| Kategori | İşaret / dosya | Örnekler |
|---|---|---|
| Linux backend | `-m linux` (119) | nft JSON üretimi, yalnız `inet batcave` tablosu, Docker/iptables-nft sistem kuralları, pkexec, açılış servisi |
| Windows backend | `-m windows` (85) | COM kural ekleme/güncelleme/silme, yarım kalan kuralı geri alma, UAC, netsh, zamanlanmış görev, yardımcı süreç Windows işlemleri |
| Rule Manager | test_rule_manager, test_security_phase8 | ekle/güncelle/sil, geçmiş ve geri yükleme planı, başarısızlıkta store'un değişmemesi |
| Veritabanı | test_database | v1→v4 göç, yeni sürüm şemayı reddetme, bozuk dosya, SQL enjeksiyonu (parametreli sorgu), atomik `replace_all` |
| GUI | `-m gui` (161) | sayfalar, diyaloglar, boş/hata/yükleniyor durumları, düzen, Türkçe metin |
| IP / port doğrulama | test_validation, test_validation_edge | enjeksiyon denemeleri, ASCII dışı rakamlar, IPv6 zone id, CIDR, port aralıkları, 0.0.0.0/0 risk uyarısı |
| Kural oluşturma / kaldırma | test_nft, test_windows_com, test_windows_helper_ops, integration | sahte ve gerçek (namespace) nft ile tam döngü |
| Hata durumları | test_error_cases | nft zaman aşımı/bozuk JSON, yazma hatası bildirimi, günlük dosyası, bozuk ayar |
| Yetkisiz erişim | test_unauthorized_access | whitelist dışı işlem, bozuk parametre, sistem kuralını düzenleme/silme, iptal edilen pkexec, firewall kapatma işleminin hiç olmaması |
| Başlatma | test_app_startup, test_cli | bozuk DB kenara alınır, yeni sürüm DB ile çıkış kodu 2 |

## Çalıştırma

```bash
# Hepsi (sahte backend'ler, ekransız GUI)
QT_QPA_PLATFORM=offscreen pytest

# Platforma göre ayrı ayrı
pytest -m "linux and not integration"
pytest -m "windows and not windows_real"
pytest -m gui

# Gerçek nft, izole ağ namespace'inde (ana sistem değişmez)
sudo unshare --net env BATCAVE_NETNS_TEST=1 .venv/bin/pytest tests/integration

# Gerçek Windows'ta salt-okunur testler (yönetici gerekmez, hiçbir şey yazılmaz)
set BATCAVE_WINDOWS_REAL_TEST=1
pytest -m windows_real

# Kapsam raporu
pytest --cov
```

## Sürekli entegrasyon

`.github/workflows/tests.yml`:
- **Linux** (ubuntu-24.04, Python 3.12 ve 3.13): ruff, mypy, Linux testleri, tüm testler +
  kapsam, `sudo unshare --net` ile gerçek nft testleri.
- **Windows** (windows-2022): ruff, mypy, Windows testleri, tüm testler + kapsam,
  salt-okunur gerçek Windows testleri.

## Phase 9'da bulunan ve düzeltilen hatalar

1. `batcave-cli` bellek içi veritabanı kullanıyordu; uygulamayla aynı veritabanını paylaşmıyordu.
2. Port alanı Arapça-Hint rakamlarını ("٢٢") kabul ediyordu; artık yalnızca 0-9.
3. IPv6 zone id ("fe80::1%eth0") kabul ediliyordu; artık reddediliyor.
4. Kaynak `0.0.0.0/0` olan engelleme kuralı risk uyarısı vermiyordu; artık "tüm trafik" sayılıyor.
5. Bozuk veritabanı dosyası uygulamayı çökertiyordu; artık `batcave.bozuk-<zaman>.db` olarak
   kenara alınıp yenisi oluşturuluyor ve kullanıcı uyarılıyor. Daha yeni sürümün veritabanı
   değiştirilmeden bırakılıyor.
6. nft zaman aşımı / bozuk çıktı ham Python hatası olarak çıkıyordu; artık anlaşılır NftError.
7. Günlük ayarı tekrar yapılınca eski günlük dosyası açık kalıyordu; bellek içi veritabanı
   bağlantısı kapanmıyordu.
8. Windows'a özgü tip hataları (`os.geteuid` vb.) `mypy --platform win32` ile bulundu ve düzeltildi.

## Sınırlamalar

- Windows testleri bu ortamda yalnızca sahte COM ile çalıştı. Windows CI işi ve
  `windows_real` testleri henüz gerçek bir Windows makinede çalıştırılmadı.
- Açılış servisi / görev gerçek bir yeniden başlatmada denenmedi.
