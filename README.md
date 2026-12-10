# Batcave

Windows (Windows Defender Firewall) ve Linux (nftables) için PySide6 arayüzlü masaüstü
firewall yöneticisi. Arayüz Türkçedir.

Batcave **yalnızca kendi oluşturduğu kuralları** değiştirir. Sistemde var olan kurallar
(Windows'un kendi kuralları, iptables-nft, Docker, firewalld) salt-okunur gösterilir; silinmez,
sıfırlanmaz. Firewall'u kapatma veya tüm trafiği açma işlemi yoktur.

Sürüm 0.3.0 · Lisans: MIT ([LICENSE](LICENSE)) · Geliştirici: Özer Işıkhan ·
https://github.com/sylonx/batcave

---

## 1. Kurulum

### Debian 13 (trixie)

**apt deposundan (önerilen):** bir kez ekleyin; sonraki sürümler `sudo apt update && sudo apt upgrade`
ile kendiliğinden gelir.

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://sylonx.github.io/batcave/batcave-archive-keyring.gpg \
  | sudo tee /etc/apt/keyrings/batcave.gpg >/dev/null
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/batcave.gpg] https://sylonx.github.io/batcave stable main" \
  | sudo tee /etc/apt/sources.list.d/batcave.list
sudo apt update
sudo apt install batcave
```

Depo imzalıdır; `signed-by` sayesinde bu anahtar yalnızca Batcave deposu için geçerlidir.

**Dosyadan:** [Releases](https://github.com/sylonx/batcave/releases) sayfasından `.deb`
dosyasını indirip `sudo apt install ./batcave_<sürüm>-1_amd64.deb`. Bu yolla kurulan paket
kendiliğinden güncellenmez.

`apt` gerekli paketleri (nftables, pkexec, Qt için X11/Wayland kütüphaneleri) kendisi kurar.
Kurulanlar:

| Yol | Ne |
|---|---|
| `/opt/batcave/` | Uygulama (Python ve Qt içinde gelir) |
| `/usr/bin/batcave`, `/usr/bin/batcave-cli` | Arayüz ve komut satırı aracı |
| `/usr/libexec/batcave/batcave-helper` | Yetkili yardımcı süreç (root'a ait) |
| `/usr/share/polkit-1/actions/io.github.sylonx.batcave.policy` | pkexec yetki tanımı |
| Uygulama menüsü | "Batcave" kısayolu ve simgesi |

Kaldırma: `sudo apt remove batcave`. Firewall'u bozmamak için Batcave kuralları
(`inet batcave` tablosu) ve varsa açılış servisi **olduğu gibi bırakılır**. Tamamen temizlemek
için, önce kuralları kontrol edip:

```bash
batcave-cli remove-all                               # paket kaldırılmadan önce
sudo systemctl disable --now batcave-restore.service # kurulduysa
sudo rm -f /etc/systemd/system/batcave-restore.service
sudo nft delete table inet batcave
```

Yedekler `/var/lib/batcave/backups` içinde kalır.

### Windows 10 / 11 (64 bit)

`Batcave-Setup-<sürüm>.exe` dosyasını ([Releases](https://github.com/sylonx/batcave/releases)) çalıştırın. Kurulum yönetici onayı ister ve uygulamayı
`C:\Program Files\Batcave` altına kurar. Uygulamanın kendisi **standart kullanıcı olarak**
açılır; yalnızca kural değişikliklerinde UAC onayı istenir.

> Batcave'in yönetici işlemleri yalnızca `Program Files` altına kurulmuş kopyayla çalışır.
> Kullanıcının yazabildiği bir klasörden (ör. İndirilenler) çalıştırılan kopya yönetici
> yetkisi istemez; aksi halde başka bir program o klasördeki dosyaları değiştirip yönetici
> yetkisi kazanabilirdi.

Kaldırma: Ayarlar > Uygulamalar > Batcave. Batcave kuralları ("Batcave" grubu) Windows
Defender Firewall'da bırakılır; kaldırmak için önce `batcave-cli remove-all` çalıştırın veya
Windows Defender Firewall > Gelişmiş ayarlar'dan "Batcave" grubunu silin.

### Kaynaktan (geliştirme)

Python 3.12+ gerekir.

```bash
# Debian 13
sudo apt install python3-venv nftables pkexec
./scripts/setup_venv.sh && .venv/bin/batcave
```

```powershell
# Windows (yönetici gerekmez)
.\scripts\setup_venv.ps1; .\.venv\Scripts\batcave.exe
```

### Paketleri derleme

| Hedef | Komut | Çıktı |
|---|---|---|
| Debian 13 `.deb` | `sh packaging/linux/build_deb.sh` (Debian 13 üzerinde; `binutils`, `python3-venv` gerekir) | `build/batcave_<sürüm>-1_amd64.deb` |
| Windows EXE + kurulum | `powershell -ExecutionPolicy Bypass -File packaging\windows\build_exe.ps1` (Inno Setup 6 varsa kurulum programı da üretilir) | `build\dist\batcave\Batcave.exe`, `build\Batcave-Setup-<sürüm>.exe` |
| İkisi birden (GitHub) | Actions > "Paketler" > Run workflow | indirilebilir paketler |

### Yeni sürüm yayınlama

1. `src/batcave/__init__.py` içindeki `__version__` değerini artırın (ör. `0.1.1`) ve `main`
   dalına birleştirin.
2. "Paketler" iş akışı kendiliğinden başlar: `.deb` ve Windows kurulum programını derler, test
   eder, `v0.1.1` etiketiyle GitHub Release oluşturur ve apt deposunu (`gh-pages` dalı, GitHub
   Pages) günceller. Depoda her paketin son 3 sürümü tutulur. (`v*` etiketi göndermek de olur.)

İmzalama anahtarı depo ayarlarında `APT_SIGNING_KEY` secret'ı olarak durur; açık anahtarı
`batcave-archive-keyring.gpg` olarak yayımlanır.

PyInstaller **tek klasör** modunda kullanılır. Tek dosya (onefile) modu kodu kullanıcının
yazabildiği geçici klasöre açtığı için yönetici olarak çalışan yardımcı süreçte güvenli değildir.

---

## 2. Kullanım

Uygulama menüsünden "Batcave"i açın. Sol menü:

| Sayfa | Ne yapar |
|---|---|
| **Genel Bakış** | Firewall durumu, işletim sistemi, aktif bağlantı sayısı, canlı trafik grafiği, kural özeti, bugünün engellenen/izin verilen sayıları, son olaylar; Windows'ta kurallar atlayabilecek üçüncü taraf güvenlik duvarı/antivirüs uyarısı |
| **Firewall Kuralları** | Kural ekle, düzenle, devre dışı bırak, sil; sistem kurallarını salt-okunur incele; kural geçmişi ve geri yükleme |
| **Aktif Bağlantılar** | Yerel/uzak adres ve port, protokol, durum, süreç, PID; arama, filtre, sıralama |
| **Uygulama Denetimi** | Çalışan uygulamalar; Windows'ta uygulama bazlı izin ver/engelle |
| **Güvenlik Olayları** | 6 kategori, arama, tarih aralığı, CSV dışa aktarma |
| **Ağ İzleme** | Anlık indirme/yükleme hızı, toplamlar, ağ arayüzü seçimi, trafik geçmişi |
| **Ayarlar** | Arayüz dili (Türkçe / English; yeniden başlatınca uygulanır), sistem tepsisine küçültme, animasyonlar, dar menü, bildirimler (engellenen bağlantı, kural değişikliği, masaüstü), yenileme sıklığı, grafik geçmişi (5 dk - 1 saat), kayıt saklama süresi (1-365 gün), oturum açılınca başlatma (yalnızca kendin için ya da yönetici izniyle tüm kullanıcılar için), küçültülmüş başlatma, açılış servisi/görevi durumu ve kaldırma |
| **Hakkında** | Sürüm, lisans, geliştirici |

### Kural ekleme

"Yeni kural" (Ctrl+N): ad, açıklama, yön (gelen/giden), eylem (izin ver/engelle), protokol
(TCP/UDP/ICMP/tümü), yerel ve uzak port (ör. `22`, `8000-8080`), kaynak ve hedef IP veya CIDR
(ör. `192.168.1.0/24`), süre (kalıcı/geçici). Girdiler kaydetmeden önce doğrulanır.

Uzak erişimi kesebilecek kurallar (ör. 22/SSH, 3389/RDP engeli veya tüm adreslere uygulanan
engel) için önce uyarı gösterilir. Her değişiklik onay ister; toplu silme yazılı onay ister.

- **Kalıcı kural:** yeniden başlatmadan sonra da kalır (Linux'ta onayınızla kurulan
  `batcave-restore.service`, Windows'ta firewall'un kendisi saklar).
- **Geçici kural:** yeniden başlatmada silinir.
- **Kural geçmişi:** her değişiklikten önce Batcave kurallarının bir görüntüsü saklanır
  (son 50). "Geçmiş" düğmesiyle önceki bir duruma dönülebilir; yalnızca Batcave kuralları
  değişir ve ne ekleneceği/silineceği önce gösterilir.

### Komut satırı

```bash
batcave-cli status
batcave-cli list --own
batcave-cli add --name "SSH engelle" --direction inbound --action block \
    --protocol tcp --local-ports 22 --source 203.0.113.0/24 [--temporary] [--disabled] [--log]
batcave-cli update <id> --name "SSH izin" --direction inbound --action allow --protocol tcp --local-ports 22
batcave-cli remove <id>
batcave-cli remove-all      # Batcave'in oluşturduğu TÜM kuralları kaldırır
```

Komut satırı ve arayüz aynı kural veritabanını kullanır.

Kısayollar: Ctrl+F arama, F5 yenile, Ctrl+N yeni kural, Delete seçili kuralı sil (onaylı),
Esc ayrıntı panelini kapat, Ctrl+B menüyü daralt.

---

## 3. Yetkilendirme

Arayüz her zaman **standart kullanıcı** olarak çalışır. Yetki gereken her işlem ayrı bir
yardımcı sürece devredilir:

| | Linux | Windows |
|---|---|---|
| Yükseltme | `pkexec` (polkit) | UAC |
| Ne zaman | Kuralları okuma ve değiştirme, günlük okuma | Kural değiştirme, firewall günlüğünü açma/okuma |
| Parola | Yönetici parolası; oturumda 5 dakika hatırlanır (`auth_admin_keep`) | Her işlemde UAC onayı |
| Çalışan | `/usr/libexec/batcave/batcave-helper` (root'a ait) | `C:\Program Files\Batcave\Batcave.exe` |

Yardımcı süreç:
- Yalnızca tanımlı işlemleri kabul eder (kural ekle/güncelle/sil, Batcave kurallarını geri
  yükle, durum oku, günlük oku). Firewall'u kapatma, tüm kuralları silme veya komut çalıştırma
  işlemi **yoktur**.
- Tüm girdileri yeniden doğrular. Shell kullanmaz; komutlar argüman listesiyle çalışır.
- Her değişiklikten önce **tam firewall yedeği** alır (Linux: `/var/lib/batcave/backups/*.nft`,
  Windows: `%ProgramData%\Batcave\backups\*.wfw`, son 20). Yedek alınamazsa değişiklik yapılmaz.
  Uygulama bu yedekleri kendiliğinden geri yüklemez; gerekirse elle:
  `sudo nft -f <dosya>` veya `netsh advfirewall import <dosya>`.
- Bir değişiklik yarıda kalırsa önceki duruma geri alır (rollback).

Kuralların tanınması:

| | Windows | Linux |
|---|---|---|
| Yer | Windows Defender Firewall | Ayrı `inet batcave` tablosu |
| Kimlik | Grup `Batcave` + ad sonunda `[bcv:<12 hex>]` | Yorum `batcave:<12 hex>:<ad>` |

---

## 4. Desteklenen özellikler

| Özellik | Windows | Linux |
|---|---|---|
| Kural ekle/düzenle/sil/devre dışı bırak | ✓ | ✓ |
| Gelen/giden, izin/engel, TCP/UDP/ICMP/tümü | ✓ | ✓ |
| Port ve port aralığı, IP ve CIDR (IPv4/IPv6) | ✓ | ✓ |
| Kalıcı ve geçici kurallar | ✓ | ✓ |
| Sistem kurallarını görüntüleme (salt-okunur) | ✓ | ✓ (iptables-nft, Docker dahil) |
| Uygulama bazlı filtreleme | ✓ | ✗ (aşağıya bakın) |
| Engellenen/izin verilen bağlantı günlüğü | Profil günlüğü (pfirewall.log, onayla açılır) | Kural bazında (nft `log`, journald) |
| Aktif bağlantılar, trafik grafikleri | ✓ | ✓ |
| Kural geçmişi ve geri yükleme | ✓ | ✓ |
| Değişiklik öncesi tam yedek | ✓ | ✓ |
| Komut satırı aracı | ✓ | ✓ |

---

## 5. Sınırlamalar

- **Linux'ta uygulama bazlı filtreleme yoktur.** nftables bir paketin hangi programdan
  geldiğini bilemez; Uygulama Denetimi sayfası Linux'ta bunu açıkça belirtir.
- Linux'ta nftables her tabloyu ayrı değerlendirir: Batcave'deki "izin ver" kuralı başka bir
  tablodaki (iptables-nft, firewalld, Docker) engeli aşamaz.
- Windows'ta kural başına günlük tutulamaz; yalnızca profil bazında `pfirewall.log`, ve bu
  günlük kural adı içermez.
- Kural başına tek kaynak ve tek hedef adres (IP/CIDR) desteklenir. Linux'ta kural adı `:`
  içeremez.
- Windows sürümü gerçek bir Windows makinede kural ekleme ve engelleme ile denendi.
  Kaspersky gibi kendi güvenlik duvarını veya web korumasını çalıştıran ürünler trafiği
  Windows Güvenlik Duvarı'ndan önce yakalayıp Batcave kurallarını etkisiz bırakabilir;
  Genel Bakış bu ürünleri Windows Güvenlik Merkezi'nden okuyup uyarır (Windows Server'da
  Güvenlik Merkezi olmadığı için uyarı gösterilmez).
- Açılış servisi (Linux) ve geçici kural temizleme görevi (Windows) gerçek bir yeniden
  başlatmada denenmedi.
- `.deb` paketi Debian 13 konteynerinde kuruldu ve çalıştırıldı (yardımcı süreç gerçek nft ile
  kural ekleyip sildi, arayüz ekransız modda açıldı). Gerçek bir masaüstünde (X11/Wayland)
  denenmesi gerekiyor. Yalnızca amd64 paketi var.
- Sistem tepsisine küçültme ve masaüstü bildirimleri sistem tepsisi olan masaüstlerinde
  çalışır (GNOME'da AppIndicator uzantısı gerekir); tepsi yoksa ayar kaydedilirken uyarı
  verilir. Oturum açılınca başlatma Linux'ta `~/.config/autostart/batcave.desktop`,
  Windows'ta `HKCU\...\Run` kaydını kullanır; yönetici izni gerekmez. Tüm kullanıcılar
  için seçeneği `/etc/xdg/autostart/batcave.desktop` ya da `HKLM\...\Run` yazar ve yönetici
  izni ister. İkisi birden açıksa Batcave yine tek pencere açar (ikinci kopya kapanır).
- Engellenen bağlantı bildirimi, bağlantı günlüğünden yeni kayıt alındığında çalışır;
  Batcave trafiği kendisi canlı izlemez. Grafik geçmişi yalnızca grafik görünürken
  kaydedilir.

---

## 6. Geliştirme

### Testler

Testler gerçek firewall'u değiştirmez (sahte nft/COM, izole ağ namespace'i).

```bash
QT_QPA_PLATFORM=offscreen pytest          # hepsi
pytest -m "linux and not integration"     # Linux backend
pytest -m "windows and not windows_real"  # Windows backend (sahte COM)
pytest -m gui                             # arayüz
pytest --cov                              # kapsam
sudo unshare --net env BATCAVE_NETNS_TEST=1 .venv/bin/pytest tests/integration  # gerçek nft, izole
ruff check src tests && mypy
```

Ayrıntılar: [docs/phase9/PHASE9.md](docs/phase9/PHASE9.md).

### Mimari

```
src/batcave/
  app.py                 Başlatma, bağımlılıkları bağlama
  cli.py                 batcave-cli
  helper.py              Yetkili yardımcı süreç (whitelist işlemler, JSON protokol)
  core/                  platform_info, privileges, paths, logging_setup, errors, validation, risk, text
  models/                firewall (kural), connection, application, event
  backends/              FirewallBackend (ABC), WindowsFirewallBackend, LinuxFirewallBackend,
                         nft, windows_com, linux_boot, windows_task, packet_log, system_backup
  services/              FirewallManager, RuleManager, RuleStore, RuleHistory, ConnectionMonitor,
                         ApplicationControl, ConnectionLogImporter, LogManager,
                         DatabaseManager, SettingsManager, ElevationService
  gui/                   MainWindow, themes/, components/, pages/, data/, gallery
packaging/               PyInstaller tanımı, Debian paketi, Windows kurulum programı
tests/                   Sahte backend'li testler, integration (netns), windows_real (salt-okunur)
```

Tasarım: [docs/design/DESIGN_SYSTEM.md](docs/design/DESIGN_SYSTEM.md) ·
Aşama raporları: [phase3](docs/phase3/PHASE3.md), [phase4-6](docs/phase4-6/PHASE4-6.md),
[phase7](docs/phase7/PHASE7.md), [phase8](docs/phase8/PHASE8.md),
[phase9](docs/phase9/PHASE9.md), [phase10](docs/phase10/PHASE10.md) ·
Bileşen galerisi: `python -m batcave.gui.gallery`
