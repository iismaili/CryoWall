# KORU — Benchmark Raporu (Faz 02, Faz 04, Faz 05 & Faz 06)

**Son güncelleme:** 2026-12-15  
**Hedef ortam (Ölçülen):** Fedora Linux 45 KDE Plasma sandbox, çekirdek `7.3.8-300.fc45.x86_64`, `tmpfs` (`/tmp/*`), `uid=1000` (ayrıcalıksız), eBPF **kapalı**, mod **`OBSERVE` / `ALERT_ONLY`** (salt notify, `FAN_OPEN_PERM` kapalı).  
**Referans VM durumu:** Ayrıcalıklı Fedora VM benchmark koşusu henüz yapılmadı (`02-TEKNIK-FIZIBILITE/poc/vm/run_vm_pocs.sh`).

---

## 0. Faz 06 — Risk Motoru Sıcak Yol, Bellek Tavanı, Entropi ve Sentetik FP/FN Ölçümleri (1 warmup + 5 koşu)

| Senaryo | Kapsam / Girdi | Hız (`events/s`) | Gecikme (`p50 / p95 / p99`) | `VmHWM` (RSS Tepe) | CPU / Tahliye / FD / FP-FN | Bütçe Durumu (`SUCCESS_METRICS.md`) |
|---|---|---|---|---|---|---|
| **Sıcak yol `DetectionEngine::evaluate` (kararlı)** | `64` aktif PID, `50.000` olay/koşu × `5` (+ grup korelasyonu) | `954.688–1.001.417 olay/s` | `0.92 µs` / `0.99–1.00 µs` / `1.02–1.32 µs` | `3.780–3.800 KiB` (`3.71 MiB`) | `cpu_ticks = 4–5` (`40–50 ms`/50k olay), `FD = 6->6`, `evict = 0` | **Karşılandı (sandbox)** |
| **Sıcak yol `DetectionEngine::evaluate` (PID seli)** | `10.000` benzersiz PID, `max_tracked_processes = 2.048`, `50.000` olay/koşu × `5` | `819.016–850.102 olay/s` | `1.08–1.09 µs` / `1.20–1.37 µs` / `1.32–1.88 µs` | `14.028–14.080 KiB` (`13.75 MiB`, 5 koşuda sabit) | `cpu_ticks = 5–6`, `tracked_procs = 2048` (tavan aşılmadı), `evict_cap = 47.952`, `FD = 6->6` | **Karşılandı (sandbox)** |
| **Sıcak yol dışı `EntropySampler::analyze_bytes`** | `4.096 B`/dosya, `512` örnek/koşu × `5` (`2 MiB`/koşu) | — | `2.32–2.33 µs` / `2.34–2.36 µs` / `2.36–2.39 µs` | Sabit (`13.75 MiB` süreç içinde) | `0 B` içerik saklandı (`DH-01`) | **Karşılandı (sandbox)** |
| **Sentetik FP/FN replay paketi** | `14` deterministik fixture (`tests/fixtures/detection/`) | — | Deterministik (`run1 == run2`) | — | **FP (`SUSPEND`/Critical): `0/7`**, **Saldırı tespiti: `5/5`** (`canary_burst` 5. adımda / ≤3 dosyada), **Güvenlik kapıları: `2/2`** | **Karşılandı (sentetik)** |

---

## 1. Faz 05 — Canary Yönetimi Maliyet ve Sıcak Yol Ölçümleri (1 warmup + 5 koşu)

| Senaryo | Kapsam / Girdi | Ölçülen Gecikme (`p50 / p95 / p99`) | Disk / Metadata / Yenileme Gürültüsü | `VmHWM` (RSS Tepe) | Kayıp / FP / FD Deltası | Bütçe Durumu (`SUCCESS_METRICS.md` / `ADR-005`) |
|---|---|---|---|---|---|---|
| **Canary kurulum + kararlı durum uzlaştırması** | `16` kök × `2` = `32` canary (`2.048 B`/dosya), tohum `0x42` | Kurulum: `2.80 ms` (tek sefer); Uzlaştırma (32× stat+SHA-256): `p50 = 1.51 ms`, `p95 = 1.55 ms`, `max = 1.55 ms` | Disk: `65.536 B` (`64 KiB`); Registry JSON: `18.124 B` (`< 1 MiB` tavanı); **Kararlı durum yeniden yazımı: `0 B`** *(sıfır yedek/sync gürültüsü)* | `6.516 KiB` (`6.36 MiB`) | `0` eksik / `0` bozulma | **Karşılandı (sandbox)** |
| **Sıcak yol `CanaryLookupIndex::lookup`** | `32` aktif canary, `50.000` arama/koşu × `5` | `p50 = 164–210 ns` / `p95 = 203–259 ns` / `p99 = 222–265 ns` | Sabit bellekli harita (`<= 64` girdi) | `6.516 KiB` (`6.36 MiB`) | `0` kayıp | **Karşılandı (sandbox)** |
| **Canlı `fanotify` + Canary indeksi + 2 canary inode işareti** | `16 KiB` tampon, `2.000` dosya / `8.000` olay/koşu × `5` | `p50 = 1.22–1.27 µs` / `p95 = 1.50–1.86 µs` / `p99 = 1.67–2.39 µs`; `wall_eps = 63.360–68.880 olay/s`; `adapter_eps = 686.337–776.643 olay/s` | Kararlı durum yazımı `0 B`; `attached_canary_inode_marks = 2` | `6.516 KiB` (`6.36 MiB`) | `drops = 0`, **`fp_alerts = 0`**, `FD = 6 -> 6` (`delta = 0`) | **Karşılandı (sandbox)** |

- **Sandbox `name_to_handle_at(2)` notu:** Sandbox `seccomp` politikası `name_to_handle_at(2)` sistem çağrısını `ENOSYS` (`errno=38`) ile kapattığı için `handles_captured = 0/32` olarak gözlemlenmiş ve `LinuxFileIdentityProbe` güvenli biçimde `(device_id, inode)` + `SHA-256` + hedefli canary inode işareti fallback'ine düşmüştür. `mount_id`/`file_handle` eşleştirme ve uyuşmazlık tespiti birim testle (`verifies_mount_id_and_file_handle_matching_and_mismatch_detection`) doğrulanmıştır; gerçek `btrfs`/`ext4` üzerinde `name_to_handle_at(2)` doğrulaması Fedora VM koşusunda tamamlanacaktır.

---

## 2. Faz 04 — Rust `LinuxFanotifyObserver` Ölçümleri (1 warmup + 5 koşu, `2.000` dosya / `8.000` olay/koşu)

| Okuma Tamponu | Uçtan Uca Hız (`wall_eps`) | Adaptör Boşaltma Hızı (`adapter_eps`) | Olay Başına p50 / p95 / p99 | `VmHWM` (RSS Tepe) | Önbellek İsabeti (`hits/misses`) | Kayıp (`drops`) | FD Deltası | Bütçe Durumu (`SUCCESS_METRICS.md`) |
|---|---|---|---|---|---|---|---|---|
| `4.096 B` (`4 KiB`) | `52.084–59.341 olay/s` | `732.180–855.035 olay/s` | `1.14–1.33 µs` / `1.32–1.85 µs` / `1.59–2.11 µs` | `5.608 KiB` (`5.48 MiB`) | `11.999 / 1` (`99.99%`) | `0` | `0` (`6 -> 6`) | **Karşılandı (sandbox)** |
| **`16.384 B` (`16 KiB`, varsayılan)** | `47.419–56.876 olay/s` | `695.936–841.260 olay/s` | `1.17–1.32 µs` / `1.63–2.02 µs` / `2.00–2.57 µs` | `5.636 KiB` (`5.50 MiB`) | `11.999 / 1` (`99.99%`) | `0` | `0` (`6 -> 6`) | **Karşılandı (sandbox, seçilen varsayılan)** |
| `32.768 B` (`32 KiB`) | `32.869–62.064 olay/s` | `420.785–875.885 olay/s` | `1.03–1.89 µs` / `1.46–3.71 µs` / `1.69–4.50 µs` | `8.596 KiB` (`8.39 MiB`) | `11.999 / 1` (`99.99%`) | `0` | `0` (`6 -> 6`) | **Karşılandı (sandbox; daha yüksek RSS)** |

- **Tampon/batch seçimi:** `16 KiB` (`DEFAULT_READ_BUFFER_BYTES = 16384`) ve `DEFAULT_MAX_BATCH_EVENTS = 256`, `4 KiB` ile neredeyse aynı RSS'te (`5.50 MiB`) 4× daha geniş patlama emilimi ve kararlı `p95 <= 2.02 µs` (bütçe: `<= 1.000 µs`) sağladığı için varsayılan seçildi.
- **Sentetik çekirdek hattı (`koru-core/examples/bench_harness`, 50.000 olay):** `480.673 olay/s`, `p50 = 1.85 µs`, `p95 = 2.48 µs`, `p99 = 2.77 µs`, `dropped = 0`, `RSS = 3.832 KiB`, `FD = 6 -> 6`, `cpu_ticks_delta = 10` (`~100 ms` toplam CPU / `50.000` olay ≈ `2 µs`/olay).
- **Faz 04 CPU notu:** `fanotify_bench` içindeki `cpu_ticks = 5–6` (`50–60 ms` / `8.000` olay) değeri aynı süreçte hem dosya üreten yazıcıyı hem `LinuxFanotifyObserver` okuyucusunu birlikte içerir; tek başına daemon CPU ve boşta CPU ölçümü ayrıcalıklı VM koşusunda ayrıştırılacaktır.

---

## 3. Faz 02 Ölçüm Özeti ve `SUCCESS_METRICS.md` Bütçe Karşılaştırması

| Metrik | `SUCCESS_METRICS.md` Hipotezi | Sandbox PoC Ölçümü (5 koşu, warmup hariç) | Durum |
|---|---|---|---|
| **Sıcak yol olay işleme gecikmesi (notify)** | p95 `≤ 1 ms`, p99 `≤ 5 ms` | p50 `0.51–0.57 µs`, p95 `0.73–1.07 µs`, p99 `1.18–2.86 µs` *(C `fanotify` read+parse)* | **Karşılandı (sandbox PoC)** |
| **Sürekli olay hızı (notify)** | `≥ 2.000 olay/s` (sıfır sessiz kayıp) | `11.397–12.226 olay/s`, `overflow=0` *(2.000 dosya/koşu × 5)* | **Karşılandı (sandbox PoC)** |
| **RSS bellek tavanı (daemon)** | `≤ 40 MiB` | `VmHWM = 2.04 MiB` (`2088 KiB`, 5 koşuda sabit) | **Karşılandı (sandbox PoC)** |
| **Taşma görünürlüğü (`FAN_Q_OVERFLOW`)** | Gizli drop = `0` | 20.000 dosya patlamasında `16385` okuma, `overflow_events=1` | **Doğrulandı (sandbox PoC)** |
| **Kimlik doğrulama (sıcak yol `/proc`+`pidfd`)** | Sıcak yol içinde `≤ 1 ms` | p50 `49.6–95.7 µs`, p95 `73.3–271.1 µs` *(Python üst yükü dahil)* | **Karşılandı (sandbox PoC)** |
| **Ağır atıf (`exe` SHA-256, 20 MiB ikili)** | Sıcak yol **dışında** zorunlu | p50 `37.70 ms`, max `37.80 ms` *(sıcak yolda 37× bütçe aşımı)* | **Sıcak yol dışı zorunluluğu kanıtlandı** |
| **Boşta CPU (daemon + ajan)** | `< %0,5` | — *(uzun süreli servis koşusu VM'de ölçülecek)* | **Ölçülmedi (VM-Pending)** |
| **`FAN_OPEN_PERM` p95 / stall gecikmesi** | ADR-008 ile sınırlı | — *(`CAP_SYS_ADMIN` gerekir)* | **Ölçülmedi (VM-Pending)** |
| **Saldırı başına kaybedilen dosya (`files-lost-before-stop`)** | Canary `≤ 5`, canary'siz `≤ 25` *(hipotez)* | — *(tam detector + response VM koşusu gerekir)* | **Ölçülmedi (VM-Pending)** |
| **Yanlış pozitif / negatif (FP/FN)** | 0 otomatik `SUSPEND` FP | Faz 06 sentetik paket: `0/7` FP (`CRITICAL`/`action_eligible`), `5/5` saldırı tespiti, `2/2` güvenlik kapısı *(canlı iş yükü paketi Faz 12'de)* | **Sentetik paket doğrulandı (Faz 12 canlı VM devam)** |

## 4. Çalıştırılan Komutlar
```bash
# Faz 06 Risk motoru, PID seli, entropi ve sentetik FP/FN benchmark'ı (1 warmup + 5 koşu)
cargo run --release --offline -p koru-core --example detection_bench

# Faz 05 Canary maliyet ve sıcak yol benchmark'ı (1 warmup + 5 koşu)
cargo run --release --offline -p koru-platform --features fanotify --example canary_bench

# Faz 04 Rust fanotify adaptörü (4/16/32 KiB, 1 warmup + 5 koşu)
cargo run --release --offline -p koru-platform --features fanotify --example fanotify_bench

# Faz 03/04 çekirdek hat smoke benchmark'ı
cargo run --release --offline -p koru-core --example bench_harness -- \
  --events 50000 --max-p95-us 500 --min-eps 5000

# Faz 02 C/Python PoC komutları
gcc -O2 -Wall -Wextra -o /tmp/poc_fanotify_unpriv 02-TEKNIK-FIZIBILITE/poc/poc_fanotify_unpriv.c
/tmp/poc_fanotify_unpriv
python3 02-TEKNIK-FIZIBILITE/poc/poc_attribution_bench.py
```

## 5. Sınırlılıklar
- Ölçümler **bare-metal/VM `btrfs` veya `ext4` yerine `tmpfs`** üzerinde ve ayrıcalıksız `FAN_MARK_INODE` ile yapılmıştır; gerçek disk G/Ç'si, `name_to_handle_at(2)` ve `FAN_MARK_FILESYSTEM` maliyeti Fedora VM koşusunda (`run_vm_pocs.sh`) yeniden doğrulanacaktır.
- `poc_fanotify_unpriv` içindeki `cpu=35.2%–37.0%` değeri, tek süreçte hem **dosya üreten sentetik yazıcıyı** (`open/write/close/unlink`) hem **okuyucuyu** birlikte çalıştırdığı için yalnızca daemon CPU'su değildir; ayrı süreçli daemon CPU ölçümü VM benchmark'ında ayrıştırılacaktır.
- Bu sonuçlara dayanarak ürünün "düşük kaynaklı" veya "tam performanslı" olduğu iddia edilmez; `docs/SUCCESS_METRICS.md` bütçeleri VM koşusuna kadar **kısmen doğrulanmış hipotez** olarak kalır.
