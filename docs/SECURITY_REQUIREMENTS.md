# CyroWall — Güvenlik Gereksinimleri ve Kurtarma Yetki Modeli

**Faz:** 01 — Tehdit modeli ve güvenlik gereksinimleri  
**Durum:** Onaylandı (Faz 01)  
**İlgili belgeler:** [THREAT_MODEL.md](./THREAT_MODEL.md) · [DATA_HANDLING.md](./DATA_HANDLING.md) · [PRODUCT_BRIEF.md](./PRODUCT_BRIEF.md) · [USER_FLOWS.md](./USER_FLOWS.md)

> [!IMPORTANT]
> Bu belgedeki gereksinimler bağlayıcı tasarım sözleşmesidir. Varsayılan çalışma modu **`ALERT_ONLY`** olarak sabitlenmiştir; `SUSPEND` yalnızca açık kullanıcı onayı ve yetkilendirmeyle etkinleştirilir.

---

## 1. Yetki Ayrımı, IPC ve Çok Kullanıcılı Model

| ID | Gereksinim | Karşıladığı tehdit |
|---|---|---|
| **SR-AUTH-01** | **Ayrıcalık ayrımı:** İzleme, politika, incident günlüğü ve müdahale ayrıcalıklı sistem servisi (`cyrowalld`, root / dar Linux capability seti + systemd hardening) içinde çalışır. Masaüstü bildirimleri ve kullanıcı etkileşimi ayrıcalıksız `cyrowall-agent` (`systemd --user`) üzerinden yürütülür; `cyrowalld` kullanıcının D-Bus oturumuna doğrudan bağlanmaz. | `T-07`, `T-18` |
| **SR-AUTH-02** | **IPC kimlik, yetkilendirme ve hız sınırı:** `cyrowalld` yerel Unix domain socket üzerinden yalnızca versiyonlu ve maksimum boyutu sınırlı mesaj şeması kabul eder; eşzamanlı bağlantı sayısı ve UID başına istek hızı sınırlandırılır. Her bağlantıda `SO_PEERCRED` (UID/GID/PID) + süreç kimliği doğrulanır. Ayrıcalıklı durum değiştiren işlemler (`SUSPEND` açma, `OFF`, `Resume`, global politika/allowlist) polkit yetkilendirmesi veya eşdeğer ayrıcalıklı doğrulama gerektirir (kesin akış: Faz 02 ADR-003). | `T-03`, `T-07`, `T-17` |
| **SR-MULTI-01** | **Kullanıcı-başına kapsam ve rıza:** Politika ve korunan yollar UID'e bağlı saklanır. Bir kullanıcı yalnızca kendi sahip olduğu dizinleri koruma kapsamına alabilir; başka bir kullanıcının ev dizini o kullanıcının veya yöneticinin açık rızası olmadan kapsama alınamaz. | `T-14`, `T-17` |
| **SR-MULTI-02** | **Çapraz kullanıcı izolasyonu:** `cyrowall-agent` ve `cyrowallctl` yalnızca çağıran UID'in kendi koruma alanlarına ait redakte bildirimleri ve incident özetlerini görür. Paylaşımlı çok-UID ortak klasörler MVP'de desteklenmez. | `T-14`, `T-17` |

---

## 2. Süreç Kimliği ve Kaynak Atfı Gereksinimleri

| ID | Gereksinim | Karşıladığı tehdit |
|---|---|---|
| **SR-ID-01** | **Olay anında kimlik yakalama:** Destekleyen çekirdeklerde (Linux 6.2+) `FAN_REPORT_PIDFD` ile olay anında `pidfd` alınır; desteklenmeyen ortamda start-time (`starttime`) + UID + çözümlenmiş `exe` doğrulanır (Faz 02 PoC). | `T-01` |
| **SR-ID-02** | **Sinyal öncesi kimlik doğrulaması:** Daemon hiçbir zaman yalnızca PID numarasına dayanarak sinyal göndermez. Müdahale anında `pidfd` (tercihen `pidfd_send_signal`), süreç başlangıç zamanı ve çözümlenmiş `exe` yolu tekrar doğrulanır; uyuşmazlıkta müdahale iptal edilir. | `T-01`, `T-11` |
| **SR-ID-03** | **Bilinmeyen kimlikte müdahale yasağı:** Kimlik doğrulanamaz, PID yeniden kullanımı şüphesi oluşur veya atıf güveni `low`/`unknown` düzeyinde kalırsa otomatik `SUSPEND` kesinlikle yapılmaz; olay yalnızca `ALERT_ONLY` bildirimi ve audit kaydı üretir. | `T-01`, `T-09` |
| **SR-ATTR-01** | **Güvenilmeyen alan kuralı:** Süreç adı (`comm`), `argv[0]`, ham komut satırı ve dosya adları güvenilmeyen girdidir. Allowlist eşleştirmesi veya kaynak atfı asla yalnızca süreç adına dayanmaz. | `T-09` |
| **SR-ATTR-02** | **Kanıta dayalı atıf ve güven düzeyi:** Kaynak atfı sıcak yolun dışında, sınırlı kuyruk ve zaman aşımıyla çalışır. Her alarmda doğrulanmış kimlik, `exe` yolu/hash, sınırlı üst süreç zinciri (bağlam), oturum/cgroup/namespace bilgisi ve açık güven düzeyi (`high`/`medium`/`low`/`unknown`) döndürülür; kanıt yetersizse `unknown` raporlanır (kesin şema: Faz 06 ADR-011). | `T-09` |
| **SR-ATTR-03** | **Sahtecilik belirteçlerinin tespiti:** Silinmiş binary (`(deleted)`), `memfd_create` yürütmesi, yorumlayıcı süreçler (`python`/`bash`/`sh`/`node`) ve PID/mount namespace (Flatpak/container) sınırları kanıt nesnesinde açıkça işaretlenir; yorumlayıcı ikilileri genel amaçlı olarak kör allowlist'e alınmaz. | `T-09` |
| **SR-ATTR-04** | **Enjeksiyon farkındalığı:** `LD_PRELOAD` / beklenmedik çalışma ortamı veya allowlist'teki bir ikiliden gelen olağandışı canary/toplu-yazma davranışı sessizce bastırılmaz; en azından `ALERT_ONLY` kaydı üretme yeteneği (yüksek anomali denetimi) tasarlanır. | `T-09` |

---

## 3. Müdahale, Korumalı Liste ve Çok Süreçli Ayrım

| ID | Gereksinim | Karşıladığı tehdit |
|---|---|---|
| **SR-RESP-01** | **Varsayılan mod ve opt-in kuralı:** Kurulum sonrası varsayılan mod `ALERT_ONLY`'dir. CyroWall hiçbir koşulda kendi modunu `SUSPEND`'e yükseltmez veya izleme kapsamını genişletmez. MVP'de `SIGKILL`, dosya karantinası, toplu silme ve otomatik restore yoktur. | `T-10` |
| **SR-RESP-02** | **Değiştirilemez kritik süreç koruması:** PID 1, çekirdek iş parçacıkları (`PF_KTHREAD`), CyroWall bileşenleri (`cyrowalld`, `cyrowall-agent`, kurtarma CLI), `systemd` sistem/oturum birimleri, `dbus`, `polkit`, display manager ve KDE Plasma çekirdek oturum süreçleri hiçbir koşulda otomatik askıya alınmaz. | `T-10` |
| **SR-RESP-03** | **Modüler karar-eylem ayrımı:** Tespit/skorlama motoru doğrudan `kill(2)` veya `pidfd_send_signal` çağırmaz. Eylem yalnızca ayrı `ResponseController` bileşeninden politika, korumalı liste, allowlist ve kimlik doğrulaması geçtikten sonra yürütülür. | `T-01`, `T-10` |
| **SR-RESP-04** | **Self-`SIGCONT` ve ajan ölümü izlemesi:** Askıya alınmış bir sürecin CyroWall onayı olmadan çalışır (`RUNNING`) duruma geçmesi izlenir ve tespit edildiğinde yüksek öncelikli görünür alarm + incident güncellemesi üretilir. `cyrowall-agent` bağlantısının beklenmedik kesilmesi audit/durum kaydına işlenir. (Faz 02 ADR-010'da `SIGSTOP` ile `cgroup.freeze` / `FAN_DENY` dirençleri kıyaslanır.) | `T-07` |
| **SR-RESP-05** | **Çok süreçli fan-out ayrımı (skorlama vs eylem):** Risk motoru olayları tek PID'in yanı sıra cgroup / systemd scope / üst-süreç grubu düzeyinde toplulaştırarak çok süreçli saldırıları tespit ve rapor eder. Ancak MVP'de **otomatik müdahale yalnızca doğrulanmış aktif fail sürece uygulanır**; üst/kardeş süreç ağacı otomatik askıya alınmaz (lineage yalnızca bağlamdır). | `T-08` |

---

## 4. Kalıcı Incident Kaydı, Durdurma Sahipliği ve Acil Kurtarma Modeli

Bu bölüm `T-11` tehdidine ve `README.md` §4 madde 6–7'ye karşılık gelen zorunlu kurtarma tasarımını tanımlar (Faz 02 ADR-007 ve Faz 07 uygulamasına temel oluşturur).

| ID | Gereksinim |
|---|---|
| **SR-REC-01** | **Kalıcı incident kaydı (write-ahead):** CyroWall bir süreci askıya almadan hemen önce (veya durdurma işlemiyle eşzamanlı `fsync` edilerek) root-only incident günlüğüne benzersiz `incident_id`, doğrulanmış süreç kimliği (`pid`, `starttime`, `uid`, `exe_path`, `exe_sha256`, varsa `cgroup`), uygulanan CyroWall eylemi (`SIGSTOP` vb.), monotonik + duvar saati zaman damgası ve tetikleyen kanıt özetini yazar. Kalıcı kayıt yazılamaz veya `fsync` başarısız olursa otomatik `SUSPEND` iptal edilir ve görünür `degraded` / `ALERT_ONLY` uyarısı üretilir. |
| **SR-REC-02** | **Durdurma sahipliği korelasyonu:** `Resume` öncesinde CyroWall şu kontrolleri uygular: (a) süreç hâlâ aynı `pid` + `starttime` + `exe` kimliğine sahip mi, (b) `/proc/<pid>/status` içinde `State: T (stopped)` görünüyor mu, (c) `TracerPid != 0` ise sürecin bir debugger (`gdb`/`strace`) tarafından tutulduğu uyarısı verilir, (d) süreç zaten CyroWall eyleminden önce durmuşsa veya birden fazla stop sinyali şüphesi varsa sahiplik **`ambiguous` (belirsiz)** olarak işaretlenir. |
| **SR-REC-03** | **Otomatik `Resume` yasağı ve zorunlu kullanıcı onayı:** Daemon çökmesi, yeniden başlatma, yükseltme veya `OFF` moduna geçişte **asla otomatik `SIGCONT` gönderilmez**. `Resume` komutu kullanıcıya doğrulanmış süreç kimliğini, mevcut durumu ve stop sahipliği sonucunu gösterir; açık kullanıcı onayı (belirsiz sahiplikte ek uyarı ve açık teyit) olmadan sinyal göndermez. PID yeniden kullanımı tespit edilirse işlem reddedilir. |
| **SR-REC-04** | **Daemon/UI arızasında acil kurtarma (`emergency-status` / `emergency-resume`):** `cyrowalld` çalışmıyorken, çöktüğünde veya D-Bus/KDE arayüzü erişilemez olduğunda kullanılabilen, daemon IPC'sine bağımlı olmayan yerel acil kurtarma komutu sağlanır. Bu araç doğrudan root-only incident günlüğünü (bütünlüğünü doğrulayarak) okur, yalnızca CyroWall sahipliğindeki açık `SUSPENDED` kayıtları `/proc` ile karşılaştırıp listeler (`emergency-status`) ve kullanıcının açık onayıyla doğrulanmış süreci devam ettirip sonucu günlüğe yazar (`emergency-resume`). |
| **SR-REC-05** | **Acil kurtarma yetki modeli:** `emergency-status` / `emergency-resume` yüksek ayrıcalıklı bir işlemi (root-only günlük okuma ve başka/durmuş sürece sinyal gönderme) yürüttüğü için `pkexec`/polkit veya `sudo`/root oturumu üzerinden açık yönetici/kullanıcı yetkilendirmesi ile çalışır; rastgele bir standart süreç (aynı-UID saldırgan `P5`) tarafından sessizce çağrılıp başka süreçlere keyfi `SIGCONT` göndermek için kullanılamaz. Günlük bütünlüğü bozulmuşsa araç bunu açıkça bildirir ve körlemesine sinyal göndermez. |

---

## 5. Dosya Sistemi, Fail-Safe ve DoS Dayanıklılığı

| ID | Gereksinim | Karşıladığı tehdit |
|---|---|---|
| **SR-FS-01** | **Kapsam çözümleme:** Korunan yollar kurulum/ekleme anında kanonikleştirilir; mount/device ve Btrfs subvolume sınırları kaydedilir. Symlink takibiyle kapsam dışı dosyalara kaçış engellenir. | `T-02` |
| **SR-FS-02** | **Güvenli dahili dosya işlemleri ve ayrıcalık düşürme:** Canary oluşturma/denetleme, incident günlüğü ve yapılandırma erişimleri `O_NOFOLLOW`, `O_CREAT|O_EXCL` ve kök dizin dosya tanıtıcısına göre göreceli/güvenli açma (`openat2` / `RESOLVE_BENEATH` + `RESOLVE_NO_SYMLINKS`) ile yapılır. Kullanıcı yazabilir dizinlerdeki canary oluşturma/temizleme işlemleri hedef kullanıcının UID/GID bağlamıyla yürütülerek ayrıcalıklı keyfi dosya üzerine yazma (symlink/rename yarışı) engellenir. | `T-02`, `T-06` |
| **SR-FS-03** | **Destek matrisi şeffaflığı:** Nested Btrfs subvolume, bind mount, FUSE, NFS/SMB ve Flatpak/container sınırları Faz 02 `docs/SUPPORT_MATRIX.md` içinde test kanıtıyla belgelenir; desteklenmeyen yollar seçildiğinde kullanıcı uyarılır. | `T-02` |
| **SR-FAIL-01** | **Salt-gözlem modlarında bloklama yasağı:** `OFF`, `OBSERVE` ve `ALERT_ONLY` modlarında hiçbir `FAN_*_PERM` (permission) işareti kaydedilmez; dosya G/Ç'si asla bekletilmez. | `T-04` |
| **SR-FAIL-02** | **Görünür fail-safe ve güvenli düşüş:** Kuyruk taşması (`FAN_Q_OVERFLOW` veya iç drop), permission timeout veya bileşen hatası asla sessiz kalmaz. Eksik telemetri penceresinde otomatik `SUSPEND` geçici olarak `ALERT_ONLY` düzeyine düşürülür ve durum kullanıcıya bildirilir. | `T-03`, `T-04` |
| **SR-FAIL-03** | **Permission timeout koruması:** Faz 02 ADR-008/010 permission-gating kullanımını onaylarsa, her izin olayı sıkı zaman aşımında fail-open (`FAN_ALLOW`) döner ve tekrarlayan timeout'ta permission-gating otomatik olarak notify moduna düşer. | `T-04` |
| **SR-FAIL-04** | **Opsiyonel eBPF ve sistem bütünlüğü:** eBPF yüklenememesi (Secure Boot, kernel lockdown, BTF yokluğu) sessiz hata üretmez; daemon `fanotify`-only moda geçip durumu raporlar. CyroWall hiçbir zaman Secure Boot, kernel lockdown veya SELinux'u devre dışı bırakmayı istemez/önermez. | `T-05` |
| **SR-DOS-01** | **Sabit bellekli sıcak yol:** Tüm olay kuyrukları, kayan pencereler (monotonik saat), süreç haritaları ve entropi örnekleme tamponları sabit üst sınıra (bounded) sahiptir. | `T-03` |
| **SR-DOS-02** | **Ağır işlerin ayrılması:** Dosya hash, sınırlı entropi örneklemesi, kaynak atfı, snapshot ve opsiyonel LLM sıcak yolun dışında, bağımsız sınırlı kuyruk ve zaman aşımıyla yürütülür. | `T-03` |
| **SR-DOS-03** | **Kaynak tavanları:** `cyrowalld` systemd servis biriminde bellek (`MemoryMax`), CPU kotası ve dosya tanıtıcı sınırları tanımlanır; tavan yaklaşımı/aşımı görünür metrik üretir. | `T-03`, `T-18` |

---

## 6. Canary ve Bildirim Selinden Korunma

| ID | Gereksinim | Karşıladığı tehdit |
|---|---|---|
| **SR-CAN-01** | **Öngörülemez canary yerleşimi:** Canary dosyaları küresel tek bir sabit ad/imza taşımaz; kurulum ve dizin bazında türetilen adlarla oluşturulur ve metadata'sı yalnızca root-only CyroWall deposunda tutulur (ayrıntı: Faz 05 ADR-005). | `T-06` |
| **SR-CAN-02** | **Düşük yanlış pozitif kuralı:** Canary'nin yalnızca okunması (`open`/`read`) tek başına `SUSPEND` veya yüksek öncelikli alarm üretmez; yüksek ağırlıklı canary sinyali **yazma, değiştirme, yeniden adlandırma veya silme** olaylarına bağlanır. | `T-06`, `T-12` |
| **SR-CAN-03** | **Canary bütünlük denetimi:** Canary dosyalarının beklenmedik kaybı/bozulması periyodik veya olay tabanlı izlenir; saldırganın canary'i sessizce kaldırması görünür uyarı üretir. | `T-06` |
| **SR-CAN-04** | **Bildirim birleştirme ve önceliklendirme:** Tekrarlayan olaylar süreç/incident bazında birleştirilir (coalescing) ve oran sınırlamasına (rate limit) tabi tutulur; bastırılan sayı kullanıcıya gösterilir. `SUSPEND`, self-`SIGCONT` ve `degraded` uyarıları gürültülü düşük öncelikli olaylar tarafından bastırılmaz. | `T-12` |

---

## 7. Depo Bütünlüğü, Yerel LLM İzolasyonu ve Tedarik Zinciri

| ID | Gereksinim | Karşıladığı tehdit |
|---|---|---|
| **SR-STORE-01** | **Root-only izin modeli:** Yapılandırma (`/etc/cyrowall`), incident/audit günlüğü (`/var/lib/cyrowall`, `/var/log/cyrowall`) ve yönetilen Btrfs snapshot kökü `root:root` `0700`/`0600` (veya yalnızca ayrıcalıklı servis hesabına yazılı) izinlerle korunur; standart kullanıcı süreçleri yazamaz. | `T-07`, `T-13` |
| **SR-STORE-02** | **Incident günlüğü bütünlüğü:** Kalıcı incident günlüğü eklemeli (append-only) yapıda tutulur ve her kayıt önceki kaydın özetini içeren hash zinciri (veya makine-yerel root-only anahtarlı MAC) ile bütünlük kontrolüne tabi tutulur; kurcalama tespitinde görünür güvenlik uyarısı üretilir. | `T-13` |
| **SR-STORE-03** | **Disk ve kota koruması:** Log/incident depoları sabit saklama süresi ve boyut tavanıyla döndürülür (`DATA_HANDLING.md` §4). Opsiyonel Btrfs snapshot (Faz 09) yalnızca disk boş alan eşiği yeterliyse alınır, eski snapshot'lar politika dahilinde budanır ve snapshot'ın yedekleme olmadığı açıkça belirtilir. | `T-13` |
| **SR-STORE-04** | **Hassas veri ayrımı:** Tam dosya yolları ve kısıtlı komut satırı bağlamı yalnızca root-only incident günlüğünde tutulur; bildirimler ve genel loglar redakte edilir (`DATA_HANDLING.md`). | `T-14` |
| **SR-LLM-01** | **Varsayılan kapalı ve salt açıklayıcı:** Yerel LLM entegrasyonu (Faz 11) varsayılan olarak kapalıdır, yalnızca açık kullanıcı etkinleştirmesi ve on-demand istekle çalışır; güvenlik kararı, süreç sinyali veya politika değişikliği yapamaz. | `T-15` |
| **SR-LLM-02** | **İzolasyon ve tool-calling yasağı:** LLM katmanı ağ erişimsiz, ayrıcalıksız süreç sınırında ve sıfır araç/komut çağırma yetkisiyle çalışır. | `T-15` |
| **SR-LLM-03** | **Prompt injection dayanıklılığı:** LLM'e yalnızca redakte, uzunluğu sınırlı, kontrol karakterlerinden arındırılmış yapılandırılmış metaveri aktarılır; dosya içeriği asla gönderilmez; token tavanı (≤1024 giriş / ≤256 çıkış) ve zaman aşımı zorunludur; hata durumunda deterministik şablon açıklamasına düşülür. | `T-15` |
| **SR-LLM-04** | **Güvenli çıktı sunumu:** LLM çıktısı UI/CLI'da güvenilmeyen düz metin olarak işlenir (HTML/script/escape-sequence çalıştırılmaz) ve "yalnızca bilgilendirici özet" etiketi taşır. | `T-15` |
| **SR-SC-01** | **Bağımlılık ve lisans hijyeni:** Her bağımlılık gerekçelendirilir, `Cargo.lock` repoya işlenir; CI'da `cargo-deny` (lisans + kaynak + zafiyet) ve `cargo-audit` çalıştırılır; eBPF/GPL uyumu ADR-009 ile sabitlenir. | `T-16` |
| **SR-SC-02** | **İmzalı dağıtım ve anahtar güvenliği:** Yayın paketleri ve checksum dosyaları imzalanır; imzalama anahtarları asla repoda tutulmaz; anahtar iptal ve rotasyon süreci Faz 13–14'te belgelenir; SBOM üretilir. | `T-16` |
| **SR-SC-03** | **Ağsız çalışma ve self-updater yasağı:** CyroWall varsayılan olarak ağ bağlantısı açmaz, gelen bağlantı dinlemez ve kendi kendini güncelleyen bir mekanizma içermez. | `T-16` |
| **SR-SC-04** | **Proje sitesi güvenliği:** Proje web sitesi yalnızca statik içerik sunar; HTTPS-only (HSTS), sıkı CSP, sıfır 3. taraf betik/font/analitik, sıfır çerez, `security.txt` ve `SECURITY.md` zorunludur (Faz 14). | `T-16` |

---

## 8. İzlenebilirlik Özeti (Tehdit → Gereksinim → Doğrulama Fazı)

| Tehdit | Ana Gereksinimler | Doğrulama Fazı |
|---|---|---|
| `T-01` PID reuse / TOCTOU | `SR-ID-01..03`, `SR-RESP-03` | Faz 02 (PoC), Faz 07, Faz 12 |
| `T-02` Symlink / bind mount / nested subvolume | `SR-FS-01..03` | Faz 02 (PoC), Faz 04, Faz 09 |
| `T-03` Olay seli / kuyruk taşması | `SR-DOS-01..03`, `SR-FAIL-02` | Faz 02, Faz 04, Faz 12 |
| `T-04` fanotify permission timeout / daemon crash | `SR-FAIL-01..03`, `SR-REC-01..04` | Faz 02 (ADR-008), Faz 04, Faz 07, Faz 12 |
| `T-05` eBPF ringbuf drop / lockdown / Secure Boot / BTF | `SR-FAIL-04` | Faz 02, Faz 08, Faz 12 |
| `T-06` Canary keşfi / silinmesi / FP | `SR-CAN-01..03`, `SR-FS-02` | Faz 05, Faz 12 |
| `T-07` Aynı-UID self-`SIGCONT` / ajan öldürme | `SR-AUTH-01..02`, `SR-RESP-04`, `SR-STORE-01` | Faz 02 (ADR-010), Faz 07, Faz 10, Faz 12 |
| `T-08` Çok süreçli fan-out / yavaş şifreleme | `SR-RESP-05` | Faz 06, Faz 07, Faz 12 |
| `T-09` Kaynak atfı sahteciliği | `SR-ATTR-01..04`, `SR-ID-03` | Faz 06 (ADR-011), Faz 12 |
| `T-10` Yanlış pozitif kritik süreç suspend | `SR-RESP-01..03` | Faz 06, Faz 07, Faz 12 |
| `T-11` Askıda kalan süreç / yanlış `SIGCONT` | `SR-REC-01..05` | Faz 02 (ADR-007), Faz 07, Faz 10, Faz 12 |
| `T-12` Alarm yorgunluğu / bildirim seli | `SR-CAN-04` | Faz 05, Faz 06, Faz 10, Faz 12 |
| `T-13` Log/snapshot kurcalama ve disk dolması | `SR-STORE-01..03`, `DH-03` | Faz 07, Faz 09, Faz 12, Faz 13 |
| `T-14` Kişisel veri sızıntısı / KVKK-GDPR | `SR-STORE-04`, `SR-MULTI-01..02`, `DH-01..05` | Faz 07, Faz 10, Faz 12, Faz 14 |
| `T-15` LLM prompt injection | `SR-LLM-01..04` | Faz 11, Faz 12 |
| `T-16` Tedarik zinciri ve dağıtım | `SR-SC-01..04` | Faz 02 (ADR-009), Faz 03, Faz 13, Faz 14 |
| `T-17` Çok kullanıcılı yetkisiz erişim | `SR-AUTH-02`, `SR-MULTI-01..02` | Faz 07, Faz 10, Faz 12, Faz 13 |
| `T-18` Root/kernel/daemon ele geçirme (kapsam dışı) | `SR-AUTH-01`, `SR-DOS-03` (savunma derinliği) | Faz 13 (systemd hardening) |
