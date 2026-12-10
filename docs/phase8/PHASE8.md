# Phase 8: Güvenlik ve Güvenilirlik

## Spesifikasyon maddeleri

| Madde | Durum |
|---|---|
| Yönetici yetkisi gerektiren işlemleri sınırlandır | GUI yetkisiz çalışır. Yetkili işler yalnızca `batcave.helper` içindeki sabit işlem listesiyle yapılır; her parametre orada yeniden doğrulanır. **Yeni:** yardımcı süreç `python -I` ile başlar (geçerli klasör, `PYTHON*` değişkenleri ve kullanıcı site-packages'ı yüklenmez). **Yeni (Windows):** UAC ile başlatılan süreç, istek dosyasının SHA-256 özetini komut satırından alır; dosya arada değiştirilmişse istek reddedilir. |
| Shell komutlarını kullanıcı girdisiyle birleştirme / güvenli subprocess | Denetlendi: `shell=True`, `os.system`, `os.popen` yok. Tüm çağrılar sabit argv listesiyle yapılıyor; nft komutları JSON ile stdin'den gidiyor. |
| IP ve port doğrulama | Formda, servis katmanında ve yardımcı süreçte üç kez doğrulanıyor. |
| Hataları logla | **Yeni:** başarısız yetkili işlemler ve arka plan hataları günlük dosyasına yazılıyor (traceback ile). Yedek yolları da günlüğe geçiyor. |
| Parametreli sorgular | Denetlendi: tüm SQL `?` parametreli; tek dinamik ifade `PRAGMA user_version` için `int()` ile. |
| **Değiştirmeden önce yedekle** | **Yeni.** Yardımcı süreç her yazmadan önce tüm firewall yapılandırmasının yedeğini alır. Linux: `/var/lib/batcave/backups/*.nft` (`nft list ruleset`, yalnızca root okuyabilir, 0600). Windows: `%ProgramData%\Batcave\backups\*.wfw` (`netsh advfirewall export`). Son 20 yedek tutulur. **Yedek alınamazsa değişiklik yapılmaz.** |
| Başarısız işlemde rollback | Linux: her değişiklik tek nft işlemi (atomik). Windows: güncelleme, toplu işlem ve geri yükleme hata olursa önceki hale döner. **Yeni:** geri alma da başarısız olursa artık sessizce geçilmiyor; hangi alanların dönmediği hata mesajında ve günlükte. |
| **Uygulama kurallarının geri alınabilmesi** | **Yeni: Kural geçmişi.** Firewall Kuralları sayfasındaki saat ikonu. Her değişiklikten önce Batcave kurallarının kopyası saklanır (son 50). Bir satırı seçip "Bu değişiklikten önceki hale dön" ile geri yüklenir. Önce neyin ekleneceği, silineceği ve değişeceği ile risk uyarıları gösterilir, onay alınır. Tek yetki istemi. Geri yükleme de geçmişe yazılır, yani o da geri alınabilir. Yalnızca Batcave kuralları değişir. |
| Uzak bağlantıyı kesebilecek işlemlerde uyar | Kural formunda, uygulama engellemede ve **yeni** geri yükleme onayında SSH/RDP/WinRM/VNC ve "tüm trafik" uyarıları. |
| Mevcut güvenlik politikalarını koru | Sistem kurallarına yazılmaz (Linux: yalnızca `inet batcave` tablosu, Windows: yalnızca "Batcave" grubu). Tam sistem yedeği uygulama tarafından otomatik geri yüklenmez, çünkü Batcave dışındaki kuralları da değiştirir. |
| Firewall'u kapatma / tüm trafiği açmayı otomatik yapma | Böyle bir işlem yok; yardımcı süreçte de tanımlı değil. |

## Elle tam geri yükleme (gerekirse)

- Linux: `sudo nft -f /var/lib/batcave/backups/<dosya>.nft`. Dosya `flush ruleset` ile başlar ve **tüm** kuralları yedektekiyle değiştirir.
- Windows (yönetici komut istemi): `netsh advfirewall import "%ProgramData%\Batcave\backups\<dosya>.wfw"`

## Değişen / yeni dosyalar

- `backends/system_backup.py` (yeni): yedek alma, güvenli klasör (sembolik bağlantı ve başkasına ait klasör reddedilir, O_EXCL/O_NOFOLLOW), budama.
- `services/rule_history.py` (yeni), DB şeması v4 (`rule_snapshots`).
- `services/rule_manager.py`: her değişiklik geçmişe yazılıyor; `plan_restore`, `apply_restore`.
- `backends/nft.py`: `replace_own_rules` (atomik), `list_ruleset_text`.
- `backends/windows_com.py`: `replace_managed` (rollback'li), raporlanan rollback hataları.
- `helper.py`: yedek her yazma işleminden önce; `*.replace_managed`; istek özeti doğrulaması.
- `gui/pages/history_dialog.py` (yeni), Firewall Kuralları araç çubuğunda geçmiş butonu.

## Testler

- `tests/test_security_phase8.py` (25 test): yedek dosyası izinleri, budama, aynı saniyede üzerine yazmama, sembolik bağlantı reddi, netsh argv; yedek alınamazsa firewall'a yazılmaması; geçersiz istekte yedek bile alınmaması; nft toplu değiştirmenin yalnızca kendi tablosuna dokunması; Windows geri yüklemede rollback; geçmiş kaydı, başarısız işlemde kayıt olmaması, geri yükleme, eski açılışın geçici kurallarının atlanması; geçmiş penceresi ve risk uyarısı; `python -I`.
- `tests/test_elevation.py`: değiştirilmiş veya özetsiz istek dosyasının reddi.
- Gerçek nft (izole ağ namespace'i): toplu değiştirmenin atomikliği ve `.nft` yedeğinin `nft -f` ile gerçekten geri yüklendiği.
- Toplam: 382 test geçti, 6 test izole namespace'te geçti. ruff ve mypy --strict temiz.

## Sınırlamalar

- Windows yedek ve geri yükleme kodu sahte COM/netsh ile test edildi; gerçek Windows'ta denenmedi.
- Linux'ta geliştirme kurulumunda yardımcı süreç hâlâ kullanıcının `.venv` klasöründen çalışıyor. Root'a ait konuma taşınması ve polkit politikası Phase 10'da (paketleme).
- Geçmiş yalnızca Batcave'in kendi kurallarını kapsar. Batcave dışındaki değişiklikler için tam sistem yedeği elle kullanılır.
