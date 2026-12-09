# KORU Hata Kataloğu (`docs/ERROR_CATALOG.md`)

Bu katalog, `crates/koru-core/src/error.rs` içindeki sabit `KORU-E*` hata kodlarıyla bire bir eşleşir. `koructl error-codes` komutu aynı tabloyu çalışma zamanında listeler.

| Hata Kodu | Önem | Özet | Güvenli Fallback Davranışı | Önerilen Kullanıcı Eylemi |
|---|---|---|---|---|
| **`KORU-E1001`** | `ERROR` | Yapılandırma dosyası sözdizimi veya alan türü geçersiz. | Daemon güvensiz başlangıcı reddeder veya önceki geçerli yapılandırmayı korur. | `koructl check-config <yol>` çalıştırıp TOML sözdizimini düzeltin. |
| **`KORU-E1002`** | `ERROR` | Yapılandırma `schema_version` değeri bu KORU sürümü tarafından desteklenmiyor. | İzleme veya müdahale başlatılmaz. | KORU sürümünü güncelleyin veya yapılandırmayı desteklenen şemaya geçirin. |
| **`KORU-E1003`** | `ERROR` | Yapılandırma güvenlik sınırlarını ihlal ediyor (ör. `/` kapsama ekli, kuyruk sınırı geçersiz, boş kapsamda `SUSPEND`, bloklamasız modda `permission_gating`). | Etkinleştirilmeden reddedilir; mod `ALERT_ONLY`/`OFF` kalır. | Korunan kökleri yalnızca kullanıcı dizinleri ve geçerli sınırlarla yapılandırın. |
| **`KORU-E2001`** | `ERROR` | Gelen telemetri olayı şema, alan veya boyut (`8192 B`) doğrulamasından geçemedi. | Olay reddedilir ve sayılır; otomatik müdahale tetiklenmez. | Bozuk üretici yükleri için daemon sağlık metriklerini inceleyin. |
| **`KORU-E2002`** | `ERROR` | Yerel IPC mesajı `4096 B` sınırını aştı veya şema doğrulamasından geçemedi. | İstek durum değişikliği yapılmadan reddedilir. | `koructl`/`koru-agent` ve `korud` sürümlerinin eşleştiğini doğrulayın. |
| **`KORU-E3001`** | `ERROR` | İstenen platform adaptörü için gerekli Linux capability/ayrıcalığı eksik. | İşletim sistemi korumaları kapatılmadan ayrıcalıksız gözlem/hata yoluna düşülür. | SELinux veya Secure Boot'u kapatmadan `korud.service` capability ayarlarını doğrulayın. |
| **`KORU-E3002`** | `WARNING` | Opsiyonel platform özelliği (`ebpf`, `btrfs`, `FAN_REPORT_PIDFD`) çekirdek/dosya sisteminde yok. | Belgelenmiş `fanotify`-only veya salt-gözlem fallback modunda devam edilir. | `koructl probe` çıktısını ve `docs/SUPPORT_MATRIX.md` tablosunu kontrol edin. |
| **`KORU-E4001`** | `CRITICAL` | Çekirdek veya kullanıcı alanı olay kuyruğu taştı; olay kaybı oluştu. | Görünür `degraded` durum; otomatik `SUSPEND` geçici olarak `ALERT_ONLY` düzeyine düşürülür (`ADR-004`). | Yoğun iş yükünü ve düşen olay sayacını inceleyin. |
| **`KORU-E5001`** | `ERROR` | Süreç kimliği doğrulanamadı (PID yeniden kullanımı, çıkmış süreç veya `low`/`unknown` güven düzeyi). | Sinyal kesin olarak iptal edilir; yalnızca `ALERT_ONLY` kaydı üretilir (`SR-ID-03`). | Olay kaydını elle inceleyin; doğrulanmamış süreç otomatik askıya alınmaz. |
| **`KORU-E5002`** | `CRITICAL` | Root-only incident günlüğü yazılamadı, `fsync` başarısız oldu veya hash zinciri bozuldu. | Otomatik `SUSPEND` engellenir (`SR-REC-01`); görünür `degraded` alarmı üretilir. | Disk alanını, `/var/lib/koru/incidents/` izinlerini ve `emergency-status` çıktısını kontrol edin. |
| **`KORU-E6001`** | `ERROR` | Sentetik test veya simülatör `/`, `$HOME` veya sandbox dışındaki bir yola erişmeye çalıştı. | İşlem derhal iptal edilir; ana makine dosyalarına sıfır dokunma. | Yalnızca sentetik test için ayrılmış geçici bir dizin verin. |
| **`KORU-E6002`** | `ERROR` | Yerel dosya sistemi veya işletim sistemi G/Ç hatası. | Sessiz bastırma yapılmadan açık hata döndürülür. | Yerel dosya izinlerini, yolun varlığını ve sistem günlüğünü kontrol edin. |
