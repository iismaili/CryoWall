# KORU — Veri İşleme, Gizlilik Envanteri ve KVKK/GDPR Uyumu

**Faz:** 01 — Tehdit modeli ve güvenlik gereksinimleri  
**Durum:** Onaylandı (Faz 01)  
**İlgili belgeler:** [THREAT_MODEL.md](./THREAT_MODEL.md) · [SECURITY_REQUIREMENTS.md](./SECURITY_REQUIREMENTS.md) · [PRODUCT_BRIEF.md](./PRODUCT_BRIEF.md) · [USER_FLOWS.md](./USER_FLOWS.md)

---

## 1. Temel Veri İşleme Kuralları (`DH-01` .. `DH-05`)

- **`DH-01` — Sıfır dosya içeriği ve sıfır bulut telemetrisi:** KORU korunan dosyaların içeriğini **hiçbir zaman** diske kaydetmez, loglamaz, bildirime eklemez, LLM'e vermez veya ağ üzerinden aktarmaz. Sınırlı entropi örneklemesi (Faz 06) yalnızca bellek içinde sabit boyutlu bir tamponda sayısal skora dönüştürülür ve ham baytlar derhal atılır. Varsayılan olarak hiçbir ağ bağlantısı kurulmaz.
- **`DH-02` — Veri minimizasyonu ve envanter zorunluluğu:** Yalnızca yerel tespit, kanıta dayalı kaynak atfı, güvenli `Resume` / acil kurtarma ve denetim için zorunlu olan olay metaverisi işlenir. İleriki fazlarda eklenecek her yeni veri alanı bu envantere işlenmeden kullanıma alınmaz (`docs/DEFINITION_OF_DONE.md`).
- **`DH-03` — Bütünlük ve erişim koruması:** Politika, incident ve audit kayıtları standart kullanıcıların yazamayacağı root-only dizinlerde (`root:root`, dizin `0700`, dosya `0600`) tutulur. Incident günlüğü eklemeli (append-only) + kayıtlar arası hash zinciri / MAC bütünlük doğrulamasıyla kurcalamaya karşı denetlenir; sabit saklama süresi ve boyut tavanıyla döndürülür.
- **`DH-04` — Katmanlı redaksiyon:** Tam dosya yolları ve kısıtlı komut satırı bağlamı yalnızca root-only incident günlüğünde saklanır. D-Bus bildirimleri, `journald` / genel operasyon logları, kullanıcı oturumu ajanı ve isteğe bağlı yerel LLM yalnızca redakte edilmiş alanları görür.
- **`DH-05` — KVKK/GDPR uyumu ve çok kullanıcılı sınır:** Veri işleme yalnızca yerel güvenlik amacı ve kullanıcının açık seçimi/rızası kapsamındadır. Çok kullanıcılı sistemde başka bir yerel kullanıcının verisi o kullanıcının veya sistem yöneticisinin açık rızası olmadan işlenmez; kaldırmada kullanıcı kayıtları yalnızca açık onayla silinir.

---

## 2. Gizlilik Veri Envanteri (`DH-02`)

| Veri kategorisi | Alanlar | Kişisel veri riski | Depolama yeri | Erişim izni | Redaksiyon kuralı | Saklama süresi / boyut tavanı |
|---|---|---|---|---|---|---|
| **Dosya içeriği** | *(Toplanmaz)* | Yüksek | Hiçbir yerde | — | Entropi örneklemesi (`EntropySampler`, ≤16 KiB, varsayılan 4 KiB) yalnızca bellek içi geçici tamponda sayısal `entropy_mbits` + `FileTypeClass` üretir ve tampon derhal sıfırlanır (`buf.fill(0)`); ham içerik 0 bayt saklanır | 0 gün / 0 bayt |
| **Kayan pencere ve grup korelasyon durumu (Faz 06)** | Monotonik halka kova sayaçları, `(device_id, inode)` / dizin FNV-1a 64-bit özetleri, cgroup/oturum/üst-PID grup özetleri, sayısal entropi taban önbelleği (`<= 1.024`) | Düşük | Yalnızca bellek içi (`korud`) | `root` süreç belleği | Dosya yolu veya içerik tutulmaz; sabit boyutlu `BoundedLruTable` tavanıyla (`max_tracked_processes`, `max_tracked_groups`) otomatik tahliye edilir | Aktif pencere (varsayılan 30 s) / bellek içi sabit tavan |
| **Politika ve kapsam yapılandırması** | Kullanıcı UID'i, seçilen koruma dizinleri, açık dışlama yolları (`excluded_paths`), aktif mod, doğrulanmış allowlist/ağırlık kimlikleri (`exe_path` + opsiyonel `exe_sha256`), risk eşikleri ve atıf/entropi bütçeleri | Düşük (ev dizini adı) | `/etc/koru/` | `root:root` `0700`/`0600` (kullanıcı yalnızca kendi özetini IPC'den okur) | Loglarda kullanıcı ev dizini `~/` veya `<protected-root>` olarak kısaltılır | Kullanıcı değiştirene veya onaylı kaldırana kadar; `< 1 MiB` |
| **Canary metaverisi** | Opak `canary_id`, kök etiketi, göreli yol (yalnızca root-only depoda), `owner_uid`, `(device_id, inode)`, opsiyonel `mount_id`/`file_handle` (tip+hex+parmak izi), boyut, SHA-256 hash, oluşturma/doğrulama zamanı, durum ve kurulum yerel 256-bit `install_seed` | Düşük | `/var/lib/koru/canary/` (`canary_registry.json`) | `root:root` `0700`/`0600` (atomik yazım) | Genel loglarda, `Debug` çıktısında ve CLI `canary status`'ta tam yol ve `install_seed` asla gösterilmez; yalnızca opak `canary_id` ve kök etiketi kullanılır | Canary aktif olduğu sürece; en fazla 64 kayıt, hard tavan `1 MiB` |
| **Incident kaydı (alarm, risk, atıf ve suspend)** | `incident_id`, zaman damgası, KORU eylemi (`ALERT`/`SUSPENDED`/`RESUMED`), doğrulanmış süreç kimliği (`pid`, `starttime`, `uid`, `exe`, `exe_sha256`, `exe_deleted`/`exe_memfd`, `comm_spoofed`), namespace izolasyon etiketi (`namespace_isolation`), üst zincir (≤5 seviye), oturum/`cgroup`/`systemd_unit`, `cwd_root_only`, yorumlayıcı betik özeti, `launch_hints`, boolean-only `ld_preload_detected` (ortam değişkeni değerleri saklanmaz), `package_owner`, atıf güven düzeyi + kanıt listesi, risk skoru/seviyesi/kanıt listesi, etkilenen dizin/örnek yollar (sınırlı sayı), bütünlük hash'i | Orta–Yüksek (dosya adları ve `uid` kişisel veri içerebilir) | `/var/lib/koru/incidents/` | `root:root` `0700`/`0600` | Root-only kayıt tam adli/kurtarma yollarını (sınırlı sayıda) tutar; **ham `argv` ve `/proc/<pid>/environ` değerleri tam olarak saklanmaz** (yalnızca maskelenmiş yorumlayıcı özeti ve boolean `ld_preload_detected`). Bildirim ve kullanıcı IPC'sinde `RedactedAttributionSummary` kullanılır (tam yol, `cwd` ve betik yolu çıkarılır). | Kapalı incident'lar varsayılan **30 gün** (yapılandırılabilir `7–90` gün), toplam tavan **50 MiB** (FIFO rotation). **Açık `SUSPENDED` kayıtları çözülene kadar otomatik silinmez.** |
| **Operasyon ve audit logu** | Servis başlangıç/durdurma, mod değişimi, policy değişikliği, `Resume` / `emergency-resume` kararları, `degraded` / `kernel_overflow` / `userspace_drop` / `permission_timeout` / `ignore_excluded` sayaçları, `privilege_degraded` ve `restart_recovery_pending` bayrakları, `koru-agent` kopuşu | Düşük | `/var/log/koru/` ve `journald` | `/var/log/koru`: `root:root` `0700`/`0600`; `journald` yalnızca redakte olay özetleri | Tam dosya yolu, dosya adı ve ham komut satırı **hiç yazılmaz**; yalnızca `incident_id`, eylem, sayaç ve hata kodu yazılır | Varsayılan **30 gün**, toplam tavan **20 MiB** (sıkıştırılmış rotation) |
| **D-Bus bildirimi ve kullanıcı oturumu özeti** | `incident_id`, zaman, KORU eylemi, süreç adı/exe taban adı, oturum bağlamı, sinyal özeti, güven düzeyi (`high`/`medium`/`low`/`unknown`) | Düşük | Bellek içi (geçici; masaüstü bildirim geçmişine yansıyabilir) | Yalnızca ilgili UID oturumu | Kişisel dosya adları, tam dosya yolları ve komut satırı argümanları **çıkarılır** (ör. "Documents içinde 18 dosya değişikliği") | Kalıcı depolanmaz |
| **Opsiyonel Btrfs snapshot (Faz 09)** | Korunan subvolume'un salt-okunur (RO) yerel kopyası | Yüksek (kullanıcının kendi dosyaları) | Yönetilen root-only snapshot kökü (ör. `/var/lib/koru/snapshots/`) | `root:root` `0700` (standart kullanıcı doğrudan yazamaz/silemez) | Yerel diskte kalır, asla dışarı aktarılmaz | Kullanıcı politikasına göre sınırlı adet/süre (ör. son `N` snapshot + disk boş alan eşiği); otomatik budama |
| **Opsiyonel yerel LLM girdisi (Faz 11)** | Redakte incident özeti (sinyal sayıları, süreç taban adı, güven düzeyi, KORU eylemi) | Düşük | Yalnızca bellek içi (varsayılan kapalı) | Ayrıcalıksız yerel LLM süreci, ağsız | Tam yol, dosya adı, `argv`, kullanıcı adı ve dosya içeriği **gönderilmez**; giriş ≤1024, çıkış ≤256 token | Kalıcı depolanmaz |

---

## 3. Redaksiyon ve Bütünlük Kuralları (`DH-03`, `DH-04`)

### 3.1 Redaksiyon Kuralları
1. **Dosya yolları:** Bildirimlerde, `journald`'da ve LLM girdisinde tam yol yerine `<korunan-kök> içinde N dosya` veya yalnızca kök dizin etiketi kullanılır. Tam yol yalnızca root-only incident günlüğünde (olay başına en fazla ör. 20 örnek yol tavanıyla) tutulur.
2. **Komut satırı (`cmdline`):** Ham `cmdline` genel loglara, bildirimlere ve LLM'e asla yazılmaz; şifre, API anahtarı veya token içerebilir (`--password=`, `--token=`, `Bearer` vb.). Root-only incident günlüğünde de ham `cmdline` yerine öncelikle doğrulanmış `exe` yolu ve hash'i saklanır; yorumlayıcı (`python`/`bash`) bağlamı için yalnızca uzunluğu sınırlandırılmış ve bilinen anahtar/değer kalıpları maskelenmiş özet saklanır.
3. **Kontrol karakteri temizliği:** Tüm kullanıcı/dosya kaynaklı dizgeler (dosya adı, `comm`) log/IPC/UI/LLM katmanlarına geçmeden önce ANSI kaçış dizilerinden ve kontrol karakterlerinden (newline injection dahil) arındırılır.

### 3.2 Incident Günlüğü Bütünlüğü (Kurcalama Direnci)
- Incident kayıtları JSONL veya SQLite yerel deposunda **eklemeli (append-only)** tutulur (`architecture.md` kuralına uygun: ek veritabanı sunucusu yok).
- Her kayıt `prev_hash` + `record_hash` (SHA-256 zinciri, isteğe bağlı root-only makine anahtarlı HMAC) içerir.
- `korud` başlangıçta ve `emergency-status` / `emergency-resume` her çalışmada zincir bütünlüğünü doğrular; kırık zincir veya yetkisiz değişiklik tespit edildiğinde görünür güvenlik uyarısı verilir ve doğrulanmamış kayda dayanarak sinyal gönderilmez.

---

## 4. Saklama Süresi, Boyut Sınırı ve Döndürme (`DH-03`)

| Depo | Varsayılan saklama | Boyut tavanı | Taşma / doluluk davranışı |
|---|---|---|---|
| Incident günlüğü (`/var/lib/koru/incidents/`) | 30 gün (kapalı kayıtlar) | 50 MiB | En eski **kapalı** kayıtlar döndürülüp silinir; açık `SUSPENDED` kayıtları korunur. Disk yazma hatasında `degraded` alarmı verilir ve yeni otomatik `SUSPEND` engellenir (kalıcı kayıt yazılamadan suspend yapılmaz). |
| Audit/operasyon logu (`/var/log/koru/`) | 30 gün | 20 MiB | Boyut/süre tabanlı rotation; sınırsız büyüme engellenir. |
| Canary metaverisi (`/var/lib/koru/canary/`) | Aktif yaşam döngüsü | 1 MiB | Sabit üst sınır; yetim kayıtlar temizlenir. |
| Opsiyonel Btrfs snapshot (Faz 09) | Politika tabanlı (ör. 7 gün / max `N` adet) | Disk boş alan eşiğine bağlı (ör. boş alan `< %15` ise yeni snapshot alınmaz) | Eski snapshot'lar yalnızca politika dahilinde budanır; disk yetersizliğinde görünür uyarı üretilir. |

---

## 5. KVKK (6698 Sayılı Kanun) ve GDPR Uyum Değerlendirmesi (`DH-05`)

KORU tamamen yerel çalışan, bulut sunucusu veya merkezi veri sorumlusu bulunmayan bir masaüstü güvenlik aracıdır. Yine de yazılımın tasarımında **6698 sayılı KVKK** ve **AB GDPR** temel ilkeleri ("privacy by design & by default") doğrudan mimari gereksinim olarak uygulanır:

| İlke (KVKK m.4 / GDPR Art. 5–7, 17, 25) | KORU tasarım karşılığı |
|---|---|
| **Hukuka ve dürüstlük kurallarına uygunluk, şeffaflık** | Varsayılan çalışma modu görünür göstergeli `ALERT_ONLY`'dir. Hangi verinin neden tutulduğu kurulumda ve Faz 14'te yayımlanacak `PRIVACY.md` belgesinde açıkça bildirilir; gizli telemetri yoktur. |
| **Belirli, açık ve meşru amaçlarla işleme (amaç sınırlaması)** | Toplanan olay metaverisi yalnızca yerel fidye yazılımı tespiti, kanıta dayalı kaynak atfı, yanlış pozitif `Resume` ve acil kurtarma amacıyla kullanılır; profilleme, reklam, analitik veya bulut paylaşımı yoktur. |
| **İşlendikleri amaçla bağlantılı, sınırlı ve ölçülü olma (veri minimizasyonu)** | Dosya içeriği 0 bayt saklanır. Tam dosya yolu ve sınırlı bağlam yalnızca root-only incident günlüğündedir; bildirim ve genel loglar redaktedir. |
| **Açık rıza / hukuki dayanak noktaları** | (1) Koruma dizinlerinin seçimi (varsayılan boş), (2) `SUSPEND` müdahale modunun açılması, (3) `Resume` onayı, (4) opsiyonel Btrfs snapshot etkinleştirme, (5) opsiyonel yerel LLM etkinleştirme, (6) kaldırma/temizlemede veri silme. Her biri açık kullanıcı eylemine bağlıdır ([USER_FLOWS.md](./USER_FLOWS.md) §3). |
| **Doğruluk ve güncellik** | Süreç kimliği olay anında doğrulanır; belirsiz durumda tahmin yürütülmez (`unknown`), yanlış sürece atıf yapılmaz. |
| **İlgili mevzuatta öngörülen veya amaç için gerekli süre kadar muhafaza** | §4'teki sabit saklama süreleri (varsayılan 30 gün) ve boyut tavanları zorunludur; otomatik döndürme uygulanır. |
| **Silme / yok etme hakkı** | Kullanıcı `koructl` veri temizleme komutuyla kapalı kayıtlarını silebilir. Kaldırma sırasında log, incident ve yapılandırma dosyaları sessizce silinmez veya zorla bırakılmaz; kullanıcıya açıkça sorulur ve yalnızca açık onayla silinir. |
| **Çok kullanıcılı sistemde üçüncü kişilerin verisi** | Çok kullanıcılı bir Fedora makinesinde bir kullanıcının KORU'yu etkinleştirmesi başka bir yerel kullanıcının ev dizinini kapsama almaz. Diğer kullanıcıların dosyaları yalnızca o kullanıcının veya sistem yöneticisinin açık rızası ve yapılandırmasıyla izlenir (`SR-MULTI-01..02`). |

---

## 6. Kaldırma ve Veri Temizleme Akışı
1. Açık `SUSPENDED` incident kaydı varsa kaldırma/temizleme öncesinde kullanıcı uyarılır ve önce inceleme/`Resume` adımı önerilir.
2. Servis durdurulur, `fanotify` işaretleri ve KORU tarafından oluşturulan canary dosyaları güvenli biçimde kaldırılır (kullanıcı dosyalarına dokunulmaz).
3. `/etc/koru`, `/var/lib/koru`, `/var/log/koru` ve varsa yönetilen snapshot'ların silinip silinmeyeceği kullanıcıya açıkça sorulur; açık onay olmadan silme yapılmaz.
4. Faz 14'te bu belgedeki envanter ve kurallar kullanıcıya dönük `PRIVACY.md` belgesine özetlenir.
