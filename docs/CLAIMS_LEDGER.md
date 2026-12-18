# CyroWall — İddia Defteri (Claims Ledger)

**Sürüm:** `0.1.0` · **Son güncelleme:** 2026-12-18  
**İlke:** `README.md`, `site/index.html`, `docs/RELEASE_NOTES_v0.1.0.md` ve kullanıcı belgelerindeki **her performans ve güvenlik iddiası** aşağıda somut bir ölçüme veya doğrulanmış teste bağlanmıştır. Ölçülmemiş veya test edilmemiş hiçbir iddia yayımlanmaz; `VM-Pending` ve `UX-Pending` kalemler açıkça ayrılır.

---

## 1. Performans İddiaları ve Kanıt Bağlantıları

Tüm ölçümler aksi belirtilmedikçe Fedora Linux 45 KDE Plasma sandbox ortamında (`7.3.8-300.fc45.x86_64`, `tmpfs`, `uid=1000`, `1 warmup + 5 koşu`) alınmıştır ([docs/BENCHMARK_REPORT.md](./BENCHMARK_REPORT.md)).

| ID | Yayımlanan İddia | Ölçülen Değer | Kanıt Komutu / Testi | Kapsam ve Sınır |
|---|---|---|---|---|
| **CL-PERF-01** | Sıcak yol olay değerlendirmesi kararlı akışta mikro-saniye düzeyindedir (`p95 < 1 ms` hedefinin altında) | Kararlı `50k` olay (`64` PID): `p50=523 ns`, `p95=609 ns`, `p99=660 ns`, medyan `1.55M olay/s`, `0` drop (`phase13_resource_bench`); `steady_10k_64pid`: `p95=0.90–1.10 µs` (`phase12_hardening_bench`) | `cargo run --release --locked -p cyrowall-platform --example phase13_resource_bench` | Sandbox süreç ölçümü; canlı cgroup v2 `CPUQuota=25%` `VM-Pending` |
| **CL-PERF-02** | Bellek kullanımı yoğun PID selinde dahi sabit üst sınırda kalır (`<= 40 MiB` hedefinin altında) | `50k` olay / `10.000` PID selinde `VmHWM=13.4–14.8 MiB` (`250k` hızlandırılmış soak: `VmRSS=17.316 KiB` sabit, **`0 KiB` artış**, `0` FD sızıntısı) | `phase13_resource_bench`, `phase12_hardening_bench` | Hızlandırılmış 250k sandbox soak; 24 saat kesintisiz VM soak `VM-Pending` |
| **CL-PERF-03** | Canary tetiklemeli sentetik hızlı saldırıda durdurma öncesi etkilenen dosya sayısı düşüktür (`<= 5` hedefi) | `50/200/500 dosya/s` sentetik yazıcılarda canlı `pidfd SIGSTOP` ile **`3 / 3 / 3` dosya** (`min/p50/max`), `0` olay kaybı (`5.08–42.20 ms` tespit→durdurma) | `cargo run --release --offline -p cyrowall-platform --features fanotify --example phase12_hardening_bench` | Sentetik sandbox yazıcı; gerçek fidye yazılımı veya sıfır veri kaybı iddiası değildir |
| **CL-PERF-04** | Canary'den kaçınan sentetik saldırıda durdurma öncesi etkilenen dosya sayısı sınırlıdır (`<= 25` hedefi) | `50/200/500 dosya/s` sentetik yazıcılarda **`14–20` dosya** (`p50: 15–18`), `0` olay kaybı | `phase12_hardening_bench` | Sentetik sandbox; çok yavaş trickle saldırılar kapsam dışıdır ([KNOWN_LIMITATIONS.md](./KNOWN_LIMITATIONS.md)) |
| **CL-PERF-05** | Yerel Unix socket IPC ve bildirim biçimlendirme etkileşimli bütçe (`<= 5 ms`) içindedir | IPC gidiş-dönüş: `p50=373 µs`, `p95=533 µs`, `p99=622 µs`; bildirim biçimlendirme `p95=2.04 µs` | `cargo run --release --offline -p cyrowall-platform --example ipc_ux_bench` | Sandbox ölçümü; canlı KDE/GNOME D-Bus oturumu `VM-Pending` |
| **CL-PERF-06** | Varsayılan olay açıklayıcı `0` token ve `< 0.1 ms` gecikmeyle çevrimdışı çalışır | Deterministik şablon: `0` token, `p50=45.3–46.9 µs`, `p95=50.0–56.5 µs`; opsiyonel LLM özet sıkıştırma giriş `686–789 / 1.024` token | `cargo run --release --offline -p cyrowall-platform --example llm_explainer_bench` | Şablon ve alt süreç adaptörü doğrulandı; gerçek GGUF ağırlık çıkarımı `VM-Pending` |
| **CL-PERF-07** | Asenkron Btrfs snapshot işçisi kritik tespit yolunu bloklamaz | `50 ms` yapay gecikmeli işlerde `max_enqueue=4.76–7.59 µs`, kritik yol `p95=84–107 µs`, `0` bloklama | `cargo run --release -p cyrowall-platform --features btrfs --example snapshot_bench` | Sandbox `tmpfs` + simülatör; fiziksel NVMe/Btrfs `ionice` `VM-Pending` |

---

## 2. Güvenlik, Doğruluk ve Uyum İddiaları

| ID | Yayımlanan İddia | Gözlenen Doğrulama | Kanıt Komutu / Testi | Kapsam ve Sınır |
|---|---|---|---|---|
| **CL-SEC-01** | Varsayılan kurulum ve çalışma modu `ALERT_ONLY`'dir; hiçbir süreci otomatik durdurmaz | `cyrowall.toml` `mode = "ALERT_ONLY"`, `protected_roots = []`, `90-cyrowall.preset = disable`; tüm opsiyonel özellikler kapalı | `cyrowalld --check-config`, `cyrowallctl check-config packaging/config/cyrowall.toml`, `phase13_packaging_e2e` | Tam doğrulandı |
| **CL-SEC-02** | Gelen ağ bağlantısı dinlemez, bulut telemetrisi ve kendi kendini güncelleyici yoktur | `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`, sıfır `AF_INET`/`AF_INET6` soket, SELinux `.te`'de sıfır TCP/UDP kuralı | `phase13_packaging_e2e::zero_inbound_network_sockets`, `verify_rpm_package.py` | Tam doğrulandı |
| **CL-SEC-03** | Sentetik meşru masaüstü iş yüklerinde yanlış pozitif otomatik `SUSPEND` üretmez; sentetik saldırı matrisini yakalar | `8` FP fixture'ında **`0/8` otomatik `SUSPEND`** (`0/8` High); `6` sentetik saldırıda **`6/6` tespit**; `ALERT_ONLY`'de `0/6` sinyal | `cargo test --workspace --locked` (`fixture_and_redaction_tests`, `docs/TEST_MATRIX.md` §1–2) | Sentetik deterministik matris; canlı uzun süreli masaüstü FP gözlemi `VM-Pending` |
| **CL-SEC-04** | Kaynak atfı sahte süreç adı ve PID reuse durumlarında yanlış meşru sürece atıf yapmaz (`unknown` döner) | `8/8 (%100)` doğru atıf/güven düzeyi, **`0/8 (%0,0)` yanlış atıf** (canlı `/proc` spoof ve Python yorumlayıcı dahil) | `phase12_hardening_tests`, `phase12_adversarial_linux` | Sandbox + canlı Linux `/proc` doğrulandı |
| **CL-SEC-05** | Süreç askıya alma `pidfd` + kimlik doğrulamalıdır, hash zincirli WAL'a yazılır ve daemon kapalıyken `emergency-resume` ile kurtarılır | PID reuse → `IdentityMismatch`, disk-full → `SIGSTOP` iptal, dışarıdan durdurulmuş süreç → `emergency-resume` dokunmaz, self-`SIGCONT` kaçışı yakalanır | `phase12_adversarial_linux`, `phase12_hardening_tests`, `phase13_packaging_e2e` | Canlı Linux `pidfd_open`/`pidfd_send_signal` testli |
| **CL-SEC-06** | `systemd` servisleri sıkı sandbox ile sertleştirilmiştir ve ajan yokken daemon çalışmayı sürdürür | `cyrowalld.service` **`1.9 OK :-)`**, `cyrowall-agent.service` **`1.0 OK :-)`**; ajan `SIGKILL` edildiğinde daemon IPC ve WAL etkilenmez | `systemd-analyze security --offline=yes`, `phase12_hardening_e2e`, `phase13_packaging_e2e` | Çevrimdışı systemd analizi + canlı E2E; tam VM `Enforcing` `VM-Pending` |
| **CL-SEC-07** | Dosya içeriği saklanmaz; genel log, bildirim, `export-report` ve LLM girdisi tam yolları ve ham komut satırını redakte eder | `4` golden JSON testi birebir eşleşti; `0 B` dosya içeriği; `/home/`, `/root/`, ANSI/HTML/secret sızıntısı engellendi | `fixture_and_redaction_tests`, `explainer_tests`, `ux_ipc_e2e` | Tam doğrulandı |
| **CL-SEC-08** | Güvenlik incelemesinde açık Kritik/Yüksek bulgu yoktur; ayrıştırıcılar fuzz testlidir | `docs/SECURITY_REVIEW.md`: `0` Kritik/Yüksek, `5` Orta + `4` Düşük (`SEC-P12-01..09`) kapatıldı; `4.096` mutasyon fuzz-smoke `0` panik, `10` fuzz hedefi | `fuzz_smoke_tests`, `fanotify_unit_and_failsafe`, `docs/SECURITY_REVIEW.md` | Statik + sandbox doğrulandı; uzun nightly libFuzzer `VM-Pending` |
| **CL-SEC-09** | Bağımlılıklar kilitlidir, lisans uyumludur ve deterministik CycloneDX 1.5 SBOM + OpenPGP/SHA-256 doğrulama akışı hazırdır | `cargo deny check` temiz, `cargo audit --no-fetch` `0` zafiyet, `97` bileşenli deterministik SBOM, RPM 18/18 yol+izin ve 1-bayt kurcalama reddi geçti | `cargo deny check`, `cargo audit --no-fetch`, `verify_rpm_package.py`, `verify_release_and_site.py` | Çevrimdışı doğrulandı; üretim anahtarı ile yayın imzası release anında yapılır |
| **CL-SEC-10** | Proje web sitesi statiktir; üçüncü taraf betik/font/analitik ve çerez içermez, sıkı CSP/HSTS ve `security.txt` sunar | `site/` HTML/CSS, `_headers` ve `.well-known/security.txt` otomatik taramadan `0` ihlal ile geçti | `python3 scripts/verify_release_and_site.py --site-dir site --headers-file site/_headers` | Kaynak + başlık politikası doğrulandı; canlı sunucu TLS/DNS taraması yayın sonrası |

---

## 3. Yayımlanması Yasak / Kanıtlanamayan İddialar

Aşağıdaki ifadeler CyroWall belgelerinde, README'sinde ve proje web sitesinde **kesinlikle kullanılmaz** (yalnızca "garanti edilmez / yerine geçmez" şeklinde açık ret bağlamında geçebilir):

- ~~"Sıfır veri kaybı garantisi"~~ → Davranış tabanlı tespit ilk dosya değişikliklerinden sonra tetiklenir (`CL-PERF-03/04`); snapshot yedekleme değildir.
- ~~"Tüm ransomware'i / fidye yazılımlarını %100 durdurur"~~ → Çok yavaş trickle saldırılar, root/kernel kompromisi ve ağ dosya sistemleri kapsam dışıdır.
- ~~"Antivirüs veya kurumsal EDR yerine geçer"~~ → CyroWall yerel, kapsamı sınırlı bir erken müdahale kalkanıdır.
- ~~"Boşta < %0,5 CPU ve 24 saat üretim VM soak doğrulandı"~~ → Uzun süreli canlı Fedora VM ölçümü henüz **`VM-Pending`** durumundadır; bu rakam hipotez olarak kalır.
- ~~"Kullanıcı arayüzü gerçek kullanıcılarla doğrulandı"~~ → İnsan UX / yerel LLM fayda değerlendirmesi **`UX-Pending`** durumundadır.
