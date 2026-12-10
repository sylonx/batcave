# Phase 10 — Paketleme

## Çıktılar

| Hedef | Dosya | Durum |
|---|---|---|
| Debian 13 (amd64) | `batcave_0.1.0-1_amd64.deb` (64 MB, kurulunca yaklaşık 240 MB) | Derlendi ve Debian 13 konteynerinde test edildi |
| Windows 10/11 (x64) | `Batcave.exe` + `batcave-cli.exe` (tek klasör), `Batcave-Setup-0.1.0.exe` | Yapılandırma hazır; **derlenmedi** (Windows gerekir) |

AppImage yerine `.deb` seçildi: yardımcı süreç root olarak çalıştığı için root'a ait bir
konumda (`/usr/libexec/batcave`) durmalı ve polkit politikası `/usr/share/polkit-1/actions`
altına kurulmalı. AppImage kullanıcının yazabildiği geçici bir klasörden çalışır ve sisteme
dosya kuramaz; bu iki şartı karşılayamaz.

## Dosyalar

- `packaging/pyinstaller/batcave.spec` — ortak PyInstaller tanımı. İki exe (arayüz + CLI),
  tek klasör. Kullanılmayan Qt parçaları (QML, PDF, sanal klavye) çıkarılır.
- `packaging/linux/build_deb.sh` — `.deb` üretir. `batcave-helper` (pkexec sarmalayıcı),
  `io.github.sylonx.batcave.policy`, `batcave.desktop`, `debian/control.in`, `debian/prerm`.
- `packaging/linux/tests/` — Debian 13 kurulum ve gerçek nft testi betikleri.
- `packaging/windows/build_exe.ps1`, `batcave.iss` (Inno Setup), `version_info.txt.in`.
- `.github/workflows/release.yml` — Debian 13 konteynerinde `.deb` derleme + `apt install`
  ile temiz kurulum testi; Windows'ta EXE + kurulum programı.

## Güvenlik kararları

1. **Yardımcı süreç yalnızca yöneticinin yazabildiği yerden yükseltilir.**
   - Linux: pkexec yalnızca `/usr/libexec/batcave/batcave-helper` çalıştırır (root:root 0755;
     `/opt/batcave` içinde root dışında yazılabilir dosya yok — testte 0). Sarmalayıcı yoksa
     veya root'a ait değilse paketlenmiş uygulama yükseltme yapmaz.
   - Windows: exe `Program Files` dışındaysa (ör. İndirilenler) UAC istenmez, hata gösterilir.
     Kurulum programı `C:\Program Files\Batcave` altına kurar.
2. **Tek dosya (onefile) kullanılmaz:** kodu kullanıcının yazabildiği geçici klasöre açar.
3. **polkit:** `auth_admin_keep` — yönetici parolası oturumda 5 dakika hatırlanır (önceden her
   işlem ayrı parola soruyordu). Uzak/etkin olmayan oturumlarda her seferinde `auth_admin`.
   Uygulama içi onaylar değişmedi.
4. **Kaldırma kuralları silmez:** paket/kurulum kaldırılınca Batcave kuralları yerinde kalır
   (aniden açılan trafik riskine karşı); temizleme adımları gösterilir.

## Debian 13 testi (`docs/phase10/debian13-test.log`)

Ağ kısıtı nedeniyle konteynerde `apt` kullanılamadı; paket `dpkg -i --force-depends` ile
kuruldu, eksik birkaç kütüphane (GL, xkbcommon, dbus, nft) ana sistemden kopyalandı.
Bu kütüphaneler pakete **konmadı** (spec'teki `BATCAVE_BUILD_ONLY_LIBDIR` filtresi).

| Kontrol | Sonuç |
|---|---|
| Debian 13.8, glibc 2.41 | ✓ |
| Kurulum, dosya sahipliği/izinleri | ✓ root:root, yazılabilir dosya yok |
| `batcave-cli --help`, standart kullanıcı | ✓ |
| Arayüz ekransız (offscreen) 15 sn | ✓ çökme yok |
| Uygulama yardımcı süreci doğru yoldan çağırıyor | ✓ `/usr/libexec/batcave/batcave-helper` |
| Yardımcı süreç: whitelist dışı işlem | ✓ reddedildi |
| Gerçek nft: kural ekle → yedek (0600, klasör 0700) → listele → sil | ✓ |
| Başka tablodaki sistem kuralı | ✓ dokunulmadı |

Eksik: gerçek bir masaüstünde (X11/Wayland) görsel deneme, `apt install` ile bağımlılık
çözümü (CI işi bunu yapar, henüz çalıştırılmadı), gerçek pkexec parola penceresi.

## Phase 10'da yapılan kod değişiklikleri

- `services/elevation.py`: paketlenmiş sürümde yardımcı süreç konumu kontrolü
  (`trusted_system_file`, `windows_protected_location`).
- `core/logging_setup.py`: Windows pencereli exe'de (`sys.stderr` yok) konsol günlüğü eklenmez.
- `pyproject.toml`: SPDX lisans alanı (setuptools ≥77).
- 4 yeni test. Toplam: 543 geçti, 12 atlandı; ruff ve mypy (Linux + win32) temiz.
