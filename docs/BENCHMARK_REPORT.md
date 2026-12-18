# CyroWall — Benchmark Raporu (Faz 02 – Faz 13)

**Son güncelleme:** 2026-12-18  
**Hedef ortam (Ölçülen):** Fedora Linux 45 KDE Plasma sandbox, çekirdek `7.3.8-300.fc45.x86_64`, `tmpfs` (`/tmp/*`), `uid=1000` (ayrıcalıksız), modlar `OBSERVE` / `ALERT_ONLY` / opt-in sandbox `SUSPEND`.  
**Referans VM durumu:** Ayrıcalıklı Fedora Workstation VM benchmark'ı, 24 saat sürekli soak, canlı `systemd-run` cgroup v2 `CPUQuota=25%` testi, canlı BPF verifier, SELinux `Enforcing` ve loopback Btrfs NVMe G/Ç koşusu `VM-Pending` (`scripts/run_vm_soak_24h.sh`, `02-TEKNIK-FIZIBILITE/poc/vm/run_vm_pocs.sh`, `scripts/run_vm_ebpf_matrix.sh`, `scripts/run_vm_btrfs_tests.sh`).

---

## 0A. Faz 13 `systemd` Kaynak Kontrolü Doğrulama Benchmark'ı (1 warmup + 5 koşu)

> **Komut:** `cargo run --release --locked -p cyrowall-platform --example phase13_resource_bench`  
> **Ayarlanan `cyrowalld.service` limitleri:** `MemoryHigh=40M`, `MemoryMax=64M`, `CPUWeight=80`, `CPUQuota=25%`, `IOWeight=50`, `Nice=0`, `TasksMax=32`, `LimitNOFILE=4096` (`cyrowall-agent.service`: `MemoryHigh=16M`, `MemoryMax=24M`, `CPUWeight=50`, `CPUQuota=10%`, `IOWeight=30`, `Nice=5`, `TasksMax=16`).

| Senaryo (`50.000` olay × 5 koşu) | Gecikme (`p50 / p95 / p99`, medyan) | Medyan Hız (`events/s`) | Tepe RSS (`VmHWM` vs `64 MiB`) | İş Parçacığı (`vs TasksMax=32`) | Açık FD (`vs 4096`) | Kayıp (`drops`) | Durum |
|---|---|---|---|---|---|---|---|
| **Kararlı akış (`steady_50k_64pids`)** | `523 / 609 / 660 ns` | `1.556.556` | `3.132 KiB (~3.1 MiB)` | `1` | `6` | `0` | **Karşılandı (sandbox)** |
| **PID seli (`burst_50k_10000pids_cap2048`)** | `771 / 880 / 984 ns` | `1.087.832` | `13.684 KiB (~13.4 MiB)` | `1` | `6` | `0` | **Karşılandı (sandbox)** |

> **Sınırlama:** Sandbox ortamında cgroup v2 `systemd-run` kısıtları uygulanmadığı için bu ölçüm bellek/iş parçacığı/FD tavanları ve sıcak yol gecikmesini süreç düzeyinde doğrular; canlı `CPUQuota=25%` + `IOWeight=50` cgroup v2 doğrulaması temiz Fedora VM koşusunda (`VM-Pending`) yürütülecektir.

---

## 0. Faz 12 Ana Değer Metrikleri — `files-lost-before-stop` ve Kaynak Atfı Doğruluğu (1 warmup + 5 koşu)

> **Komut:** `cargo run --release --offline -p cyrowall-platform --features fanotify --example phase12_hardening_bench`  
> **Not:** `files-lost-before-stop` ve `source-attribution-accuracy` CyroWall'un birincil ürün değer metrikleridir (`docs/SUCCESS_METRICS.md` §1). Sıfır veri kaybı iddia edilmez.

### 0.1 Birincil Metrik #1 — Saldırı Başına Kaybedilen Dosya (`files-lost-before-stop`, canlı `pidfd SIGSTOP`)

| Senaryo & Sentetik Yazma Hızı | İlk Olay → Durdurma (`min / p50 / max`) | `files-lost-before-stop` (`min / p50 / max`) | Olay Kaybı (`drops`) | Bütçe (`SUCCESS_METRICS.md`) |
|---|---|---|---|---|
| **Canary tetiklemeli — `50 dosya/s`** | `42.04 / 42.20 / 42.81 ms` | **`3 / 3 / 3`** | `0` | **Karşılandı (`≤ 5`, sandbox)** |
| **Canary tetiklemeli — `200 dosya/s`** | `11.32 / 11.66 / 12.44 ms` | **`3 / 3 / 3`** | `0` | **Karşılandı (`≤ 5`, sandbox)** |
| **Canary tetiklemeli — `500 dosya/s`** | `5.01 / 5.08 / 5.11 ms` | **`3 / 3 / 3`** | `0` | **Karşılandı (`≤ 5`, sandbox)** |
| **Canary'den kaçınan — `50 dosya/s`** | `287.74 / 305.75 / 344.94 ms` | **`15 / 16 / 18`** | `0` | **Karşılandı (`≤ 25`, sandbox)** |
| **Canary'den kaçınan — `200 dosya/s`** | `79.99 / 90.90 / 95.55 ms` | **`16 / 18 / 19`** | `0` | **Karşılandı (`≤ 25`, sandbox)** |
| **Canary'den kaçınan — `500 dosya/s`** | `30.87 / 32.59 / 43.04 ms` | **`14 / 15 / 20`** | `0` | **Karşılandı (`≤ 25`, sandbox)** |

### 0.2 Birincil Metrik #2 — Kaynak Atfı Doğruluğu (`source-attribution-accuracy`) ve Yanlış Atıf Oranı

| Metrik | Kapsam (8-senaryo matris + canlı `/proc`) | Ölçülen Sonuç | Hedef (`SUCCESS_METRICS.md` §1) |
|---|---|---|---|
| **Doğru atıf / uygun güven düzeyi** | Normal host ikilisi, sahte `comm` (`prctl`), silinmiş exe, `memfd:` exe, Python yorumlayıcı, Flatpak ad alanı, PID reuse, hızlı çıkış | **`8/8 (%100,0)`** *(+ canlı `/proc` spoof & Python testi geçti)* | **Karşılandı (sandbox)** |
| **Yanlış meşru sürece atıf (`false_attribution_rate`)** | Sahte `comm="systemd"`, PID reuse (`/usr/bin/kate`), çıkmış süreç | **`0/8 (%0,0)`** *(belirsizlikte `unknown`)* | **Karşılandı (`%0` hedefi)** |

### 0.3 Faz 12 Sistem Performansı, Kaynak Baskısı, FP/FN ve Hızlandırılmış Soak (1 warmup + 5 koşu)

| Senaryo | Girdi / Akış | Hız / Gecikme (`p50 / p95 / p99`) | CPU / `VmRSS` / `VmHWM` / FD | Kayıp / FP-FN | Bütçe Durumu |
|---|---|---|---|---|---|
| **Boşta (`LinuxFanotifyObserver`)** | `5 × 500 ms` boş yoklama | — | `max_cpu_ticks = 0` (`~0.00%`), `VmRSS = 3.70 MiB`, `FDs = 7` | `drops = 0` | **Karşılandı (sandbox; uzun VM koşusu `VM-Pending`)** |
| **Kararlı akış (`steady_10k_64pid`)** | `10.000` olay × `5`, `64` PID | `857k–1.029k olay/s`; `0.79–0.96 / 0.90–1.10 / 1.29–1.66 µs` | `cpu_ticks = 1`, `VmHWM = 4.10 MiB` | `drops = 0`, `evict = 0` | **Karşılandı (`p95 ≤ 1 ms`, `≥ 2k eps`)** |
| **PID seli (`flood_50k_10kpid`)** | `50.000` olay × `5`, `10.000` benzersiz PID | `743k–884k olay/s`; `0.97–1.12 / 1.09–1.38 / 1.22–2.16 µs` | `cpu_ticks = 5–6`, `VmHWM = 14.76 MiB` (tavan sabit) | `drops = 0`, `evict = 47.952` | **Karşılandı (`RSS ≤ 40 MiB`)** |
| **Kaynak baskısı yok (taban)** | `5.000` tespit + `128×4 KiB` ön plan masaüstü G/Ç × `5` | Tespit `p95 = 0.76–0.84 µs`, `p99 = 0.81–1.11 µs`; Ön plan G/Ç `p95 = 40.82–54.17 µs` | `VmRSS = 15.45 MiB` | `drops = 0` | **Ölçüldü (taban)** |
| **Eşzamanlı CPU+G/Ç baskısı altında** | Aynı iş + 2 yoğun arka plan işçisi × `5` | Tespit `p95 = 0.68–1.01 µs`, `p99 = 0.78–1.13 µs`; Ön plan G/Ç `p95 = 38.68–71.74 µs` | `VmRSS = 15.60 MiB` | `drops = 0` *(sıfır açlık)* | **Karşılandı (sandbox; `systemd-run` cgroup v2 `VM-Pending`)** |
| **Hızlandırılmış soak (`250.000` olay)** | `5 dönem × 50.000` olay, `20k` PID, `2k` cgroup | Dönem 1→5: `p95 = 2.40 → 2.33 µs`, `p99 = 2.83 → 2.61 µs` | **`VmRSS = 17.316 → 17.316 KiB` (`0 KiB` artış)**, `FDs = 6 → 6` (`0` sızıntı) | `procs = 2048/2048`, `groups = 256/256` | **Karşılandı (sandbox hızlandırılmış; 24 saat VM soak `VM-Pending`)** |
| **Sentetik FP/FN matrisi (`16` fixture)** | `8` FP (yedek, Git/IDE, dnf, ffmpeg, tar, SQLite WAL, gpg, tek-entropi) + `6` FN + `2` kapı | Deterministik (`run1 == run2`) | — | **FP `SUSPEND`: `0/8` (`0/8` High)**; **Saldırı tespiti: `6/6`** | **Karşılandı (sentetik)** |

---

## 0B. Faz 09 — Snapshot Kritik Yol Bloklamama ve Masaüstü G/Ç Gecikme Etkisi (1 warmup + 5 koşu)

> **Komut:** `cargo run --release -p cyrowall-platform --features btrfs --example snapshot_bench`  
> **Ölçüm kapsamı:** (1) `DetectionEngine` + `ResponseController` kritik yol gecikmesi (`2.000` olay/koşu × `5`) arka planda `AsyncSnapshotWorker` kapalıyken vs `50 ms` yapay gecikmeli `SimulatedBtrfsBackend` işleri + sabit kuyruk (`queue_capacity = 4`) çalışırken; (2) İzole `SandboxRoot` içinde etkileşimli masaüstü ön plan G/Ç (`128` adet `4 KiB` yazma + `sync_data` + okuma/koşu × `5`) taban, normal öncelikli arka plan `dd` (`4 MiB` + `fdatasync`) ve düşük öncelikli `ionice -c 3` (Idle) arka plan `dd` altında.  
> **Sınırlılık notu:** Sandbox `/tmp` RAM tabanlı `tmpfs` olduğundan `ionice -c 3` / cgroup `IOWeight=10` blok katmanı önceliklendirmesinin gerçek NVMe/SSD Btrfs disk çekişmesindeki etkisi tek kullanımlık Fedora VM'de `scripts/run_vm_btrfs_tests.sh` ile doğrulanacaktır (`VM-Pending`).

| Senaryo | Girdi / Akış | Gecikme (`p50 / p95 / p99`) | Enqueue / CPU / `VmHWM` | FD / Kayıp | Bütçe Durumu (`SUCCESS_METRICS.md`) |
|---|---|---|---|---|---|
| **Kritik yol — Snapshot KAPALI** | `2.000` olay/koşu × `5` | `60.59–65.94 µs` / `79.78–100.67 µs` / `136.15–170.31 µs` | `enqueue = 0 µs`, `cpu_ticks = 6–9`, `VmHWM = 3.32–3.33 MiB` | `FD = 6->6`, `q_drops = 0` | **Karşılandı (sandbox baz)** |
| **Kritik yol — Snapshot AÇIK (asenkron `50 ms` işler)** | `2.000` olay + eşzamanlı `50 ms` snapshot işleri × `5` | `52.65–64.78 µs` / `84.24–106.99 µs` / `121.81–177.00 µs` | **`max_enqueue = 4.76–7.59 µs`** (`< 0.008 ms`), `cpu_ticks = 6–8`, `VmHWM = 3.53–3.54 MiB` (`+0.21 MiB`) | `FD = 6->6`, `q_drops = 1` *(görünür, 0 bloklama)* | **Karşılandı (`p95 ≤ 1 ms`, `p99 ≤ 5 ms`, `RSS ≤ 40 MiB`)** |
| **Masaüstü ön plan G/Ç — Taban (boş arka plan)** | `128 × 4 KiB` write+sync+read × `5` (`tmpfs`) | `48.92–52.05 µs` / `56.48–68.20 µs` / `60.94–108.81 µs` | `VmHWM = 3.54 MiB` | — | **Ölçüldü (sandbox baz)** |
| **Masaüstü ön plan G/Ç — Normal öncelikli arka plan G/Ç** | Aynı ön plan + normal `dd` (`4 MiB` `fdatasync`) × `5` | `51.15–66.95 µs` / `76.64–125.45 µs` / `104.97–249.26 µs` | `VmHWM = 3.60 MiB` | — | **Ölçüldü (`tmpfs` referans)** |
| **Masaüstü ön plan G/Ç — `ionice -c 3` (Idle) arka plan G/Ç** | Aynı ön plan + `ionice -c 3 dd` × `5` (`tmpfs`) | `53.36–67.11 µs` / `86.38–124.13 µs` / `124.52–229.09 µs` | `VmHWM = 3.60 MiB` | — | **Ölçüldü (`tmpfs < 0.25 ms`; fiziksel Btrfs/NVMe `VM-Pending`)** |

---

## 0A. Faz 08 — eBPF Kapalı/Açık Karşılaştırması ve Ring Buffer Kapasite Ölçümü (1 warmup + 5 koşu)

> **Ölçüm kapsamı:** İzole `SandboxRoot` içinde 1.000 sentetik dosya oluşturma + yeniden adlandırma/koşu × `5` koşu (`fanotify` canlı `LinuxFanotifyObserver` + `DetectionEngine` kapalı/açık karşılaştırması; eBPF açık modda `EbpfCollector<SimulatedEbpfBackend>` + `EventDeduplicator` + `EbpfProcessContext` grup zenginleştirmesi), ayrıca 10.000 kayıtlık boşaltılmamış patlama altında `256 KiB..2 MiB` ring buffer boyutlandırması ve 50.000 kayıtlık ABI/ELF ayrıştırıcı ölçümü.  
> **Sınırlılık notu:** Sandbox `uid=1000` (`CAP_BPF` yok) olduğu için çekirdek tracepoint tetikleme ek yükü yerine kullanıcı alanı ringbuf tüketim, 96-bayt ABI ayrıştırma, çift-olay tekilleştirme ve süreç bağlam önbelleği maliyeti ölçülmüştür; canlı çekirdek tracepoint CPU maliyeti Fedora VM'de `scripts/run_vm_ebpf_matrix.sh` ile doğrulanacaktır.

| Senaryo | Girdi / Akış | Hız (`events/s`) | Olay Başına Gecikme (`p50 / p95 / p99`) | CPU Ticks (`/koşu`) | `VmHWM` (RSS Tepe) | Kayıp / Tekilleştirme / FD | Bütçe Durumu (`SUCCESS_METRICS.md`) |
|---|---|---|---|---|---|---|---|
| **eBPF KAPALI (`fanotify`-only + detection)** | 1.000 dosya (`5.000` olay/koşu × `5`) | `64.017–79.991 olay/s` | `0.56–0.64 µs` / `0.67–0.84 µs` / `0.84–1.33 µs` | `3–5` (`30–50 ms`) | `4.048–4.088 KiB` (`3.95–3.99 MiB`) | `fan_drops=0`, `ebpf_drops=0`, `dedup=0`, `FD=7->6` | **Karşılandı (sandbox baz)** |
| **eBPF AÇIK (`fanotify` + eBPF + dedup + detection)** | 1.000 dosya (`5.050` benzersiz + `1.000` örtüşen rename/koşu × `5`) | `39.446–61.503 olay/s` | `1.21–1.43 µs` / `1.62–3.16 µs` / `4.39–6.79 µs` | `4–7` (`40–70 ms`) | `4.944–4.960 KiB` (`4.83–4.84 MiB`, `+0.86 MiB`) | `fan_drops=0`, `ebpf_drops=0`, **`dedup=1.000/1.000`**, `FD=7->6` | **Karşılandı (sandbox; p95 `≤ 1 ms`, RSS `≤ 40 MiB`, `≥ 2k eps`)** |
| **96-bayt ABI Ayrıştırıcı + ADR-009 ELF Doğrulayıcı** | `50.000` kayıt/koşu × `5` (+ `1.000` ELF kontrolü) | `2.007.021–4.303.293 kayıt/s` | `0.20–0.39 µs` / `0.20–0.62 µs` / `0.25–0.67 µs` *(ELF: `0.53–1.09 µs`/ort.)* | — | `7.172 KiB` (`7.00 MiB`) | `0` hata | **Karşılandı (sandbox)** |

**Ring Buffer Kapasite Ölçümü (10.000 kayıtlık boşaltılmamış patlama, `96 B + 8 B = 104 B/slot`):**

| Ring Buffer Boyutu | Kabul Edilen | Çekirdek Kaybı (`kernel_drops`) | Boşaltılan (dedup sonrası) | Süre | `VmHWM` | Karar |
|---|---|---|---|---|---|---|
| `256 KiB` | `2.520 / 10.000` | `7.480` (`%74,8` kayıp) | `2.521` *(+overflow işaretçisi)* | `5.56 ms` | `4.980 KiB` | Yetersiz (yüksek patlama kaybı) |
| `512 KiB` | `5.041 / 10.000` | `4.959` (`%49,6` kayıp) | `4.097` | `7.38 ms` | `6.032 KiB` | Yetersiz |
| **`1.024 KiB` (`1 MiB`, varsayılan)** | **`10.000 / 10.000`** | **`0`** | **`4.096`** *(5.904 yineleme tekilleştirildi)* | `12.50 ms` | **`7.172 KiB` (`7.00 MiB`)** | **Seçilen varsayılan (0 kayıp, düşük RSS)** |
| `2.048 KiB` (`2 MiB`) | `10.000 / 10.000` | `0` | `4.096` | `11.41 ms` | `7.172 KiB` | 10k patlamada ek fayda yok; yüksek yükte yapılandırılabilir |

---

## 0. Faz 07 — Müdahale Gecikmesi ve `files-lost-before-stop` Ölçümleri (1 warmup + 5 koşu)

> **Ölçüm kapsamı:** İzole `SandboxRoot` içinde 120 sentetik `.pdf` belgesi (`4 KiB`, `~500 dosya/s` sentetik yazıcı çocuk süreç), canlı `LinuxFanotifyObserver` + `CanaryManager` + `EntropySampler` + `DetectionEngine` + `ResponseController` (SHA-256 hash zincirli WAL `fsync` + gerçek `pidfd_open(2)`/`pidfd_send_signal(SIGSTOP|SIGCONT)`).  
> **Sandbox notu:** Ayrıcalıksız `fanotify` (`uid=1000`, `CAP_SYS_ADMIN` yok) çekirdek kuralı gereği diğer süreçler için `meta.pid = 0` döndürdüğünden ve `seccomp` `name_to_handle_at(2)`'yi kapattığından, benchmark koşum takımı sentetik işçinin doğrulanmış kimliğini ve `canary_avoiding` senaryosundaki 4 alt dizin yansımasını bağlar; ayrıcalıklı `cyrowalld` bu veriyi doğrudan çekirdekten (`FAN_REPORT_PIDFD` + `FAN_MARK_FILESYSTEM`) alır.

| Senaryo | Girdi / Akış | İlk Olay → Durdurma (`min / p50 / max`) | WAL `fsync` + `pidfd SIGSTOP` (`min / p50 / max`) | Doğrulanmış `SIGCONT` (`min / p50 / max`) | `files-lost-before-stop` (`min / p50 / max`) | `VmHWM` / FD / Kayıp | Bütçe Durumu (`SUCCESS_METRICS.md`) |
|---|---|---|---|---|---|---|---|
| **Canary tetiklemeli patlama (`canary_triggered_burst`)** | 120 `.pdf` + 2 canary, `~500 dosya/s`, varsayılan eşik (`CRITICAL >= 80`) | `5.05 / 5.30 / 5.52 ms` | `0.56 / 0.63 / 0.83 ms` | `0.47 / 0.53 / 0.63 ms` | **`3 / 3 / 3`** *(bütçe: `≤ 5`)* | `4.248 KiB` (`4.15 MiB`), `FD = 6`, `drops = 0` | **Karşılandı (sandbox)** |
| **Canary'den kaçınan patlama (`canary_avoiding_burst`)** | 120 `.pdf` (canary atlanır), 4 alt dizin yayılımı, `~500 dosya/s`, varsayılan eşik | `30.86 / 38.81 / 43.57 ms` | `1.07 / 1.30 / 1.49 ms` | `0.82 / 1.02 / 1.58 ms` | **`14 / 16 / 20`** *(bütçe: `≤ 25`)* | `4.248 KiB` (`4.15 MiB`), `FD = 6`, `drops = 0` | **Karşılandı (sandbox)** |

---

## 1. Faz 06 — Risk Motoru Sıcak Yol, Bellek Tavanı, Entropi ve Sentetik FP/FN Ölçümleri (1 warmup + 5 koşu)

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
- **Sentetik çekirdek hattı (`cyrowall-core/examples/bench_harness`, 50.000 olay):** `480.673 olay/s`, `p50 = 1.85 µs`, `p95 = 2.48 µs`, `p99 = 2.77 µs`, `dropped = 0`, `RSS = 3.832 KiB`, `FD = 6 -> 6`, `cpu_ticks_delta = 10` (`~100 ms` toplam CPU / `50.000` olay ≈ `2 µs`/olay).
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
| **Saldırı başına kaybedilen dosya (`files-lost-before-stop`)** | Canary `≤ 5`, canary'siz `≤ 25` *(hipotez)* | Faz 07 sandbox (`~500 dosya/s` sentetik yazıcı, 5 koşu): **Canary `3/3/3`**, **Canary'siz `14/16/20`** (`detect->stop`: `5.30 ms` / `38.81 ms`, `drops=0`) | **Karşılandı (sandbox; VM doğrulaması Faz 12'de)** |
| **Faz 10 yerel IPC (`SO_PEERCRED` + JSON v1 gidiş-dönüş)** | Etkileşimli CLI/ajan `≤ 5 ms` | `ipc_ux_bench` (500 yineleme, release): p50 **`373.42 µs`**, p95 **`533.25 µs`**, p99 **`622.48 µs`**, max `1.72 ms`; bildirim biçimlendirme (5.000 yineleme): p50 **`1.65 µs`**, p95 **`2.04 µs`**, p99 **`2.28 µs`**. Sıcak yol (`fanotify` → risk skoru) etkilenmedi (IPC ayrı döngü/bağlantıdadır). | **Karşılandı (sandbox; canlı D-Bus/polkit oturumu `VM-Pending`)** |
| **Faz 11 yerel açıklayıcı & token bütçesi (`llm_explainer_bench`, 5 koşu, `Linux 7.3.8-300.fc45`, `i7-13620H`)** | Giriş `≤ 1.024` token, çıkış `≤ 256` token, isteğe bağlı (on-demand), sıcak yol etkisi `0` | Deterministik şablon (`0` token, `n=5000`): p50 **`45.3–46.9 µs`**, p95 **`50.0–56.5 µs`**, p99 **`57.0–66.8 µs`**; özet sıkıştırma+redaksiyon+istem (`24→6` kanıt): p50 **`58.5–61.4 µs`**, p95 **`62.5–64.6 µs`**, giriş tokenı tipik **`686/1024`**, yoğun **`789/1024`**; önbellek isabeti (`digest_hash`, `llm_invocations=1`): p50 **`11.1–11.7 µs`**, p95 **`15.4–19.0 µs`**; çevrimdışı alt süreç adaptör yükü (yerel sentetik runner, GGUF ağırlıkları hariç, `n=40`): p50 **`10.60–10.65 ms`**, p95 **`10.71–10.83 ms`**, çıkış **`38/256` token**; süreç `VmRSS=3.08–3.25 MiB`. Sıcak yol etkilenmedi. | **Karşılandı (token/adaptör/şablon doğrulandı; gerçek GGUF ağırlık çıkarımı `VM-Pending`)** |
| **Yanlış pozitif / negatif (FP/FN)** | 0 otomatik `SUSPEND` FP | Faz 06 sentetik paket: `0/7` FP (`CRITICAL`/`action_eligible`), `5/5` saldırı tespiti, `2/2` güvenlik kapısı *(canlı iş yükü paketi Faz 12'de)* | **Sentetik paket doğrulandı (Faz 12 canlı VM devam)** |

## 4. Çalıştırılan Komutlar
```bash
# Faz 12 Ana değer metrikleri (files-lost-before-stop, atıf doğruluğu), kaynak baskısı, FP/FN ve hızlandırılmış soak (1 warmup + 5 koşu)
cargo run --release --offline -p cyrowall-platform --features fanotify --example phase12_hardening_bench

# Faz 12 VM 24 saat soak + systemd cgroup v2 kaynak sınırı + SELinux Enforcing betiği (VM-Pending)
sudo ./scripts/run_vm_soak_24h.sh 24

# Faz 11 Yerel açıklayıcı, token bütçesi ve çevrimdışı alt süreç adaptörü benchmark'ı (5 koşu)
cargo run --release --offline -p cyrowall-platform --example llm_explainer_bench

# Faz 10 Yerel Unix socket IPC ve bildirim biçimlendirme benchmark'ı
cargo run --release --offline -p cyrowall-platform --example ipc_ux_bench

# Faz 08 eBPF kapalı/açık, ringbuf boyutlandırma ve ABI/ELF benchmark'ı (1 warmup + 5 koşu)
cargo run --release --offline -p cyrowall-platform --features fanotify,ebpf --example ebpf_bench

# Faz 07 Müdahale gecikmesi ve files-lost-before-stop benchmark'ı (1 warmup + 5 koşu)
cargo run --release --offline -p cyrowall-platform --features fanotify --example response_bench

# Faz 06 Risk motoru, PID seli, entropi ve sentetik FP/FN benchmark'ı (1 warmup + 5 koşu)
cargo run --release --offline -p cyrowall-core --example detection_bench

# Faz 05 Canary maliyet ve sıcak yol benchmark'ı (1 warmup + 5 koşu)
cargo run --release --offline -p cyrowall-platform --features fanotify --example canary_bench

# Faz 04 Rust fanotify adaptörü (4/16/32 KiB, 1 warmup + 5 koşu)
cargo run --release --offline -p cyrowall-platform --features fanotify --example fanotify_bench

# Faz 03/04 çekirdek hat smoke benchmark'ı
cargo run --release --offline -p cyrowall-core --example bench_harness -- \
  --events 50000 --max-p95-us 500 --min-eps 5000

# Faz 02 C/Python PoC komutları
gcc -O2 -Wall -Wextra -o /tmp/poc_fanotify_unpriv 02-TEKNIK-FIZIBILITE/poc/poc_fanotify_unpriv.c
/tmp/poc_fanotify_unpriv
python3 02-TEKNIK-FIZIBILITE/poc/poc_attribution_bench.py
```

## 5. Sınırlılıklar
- Ölçümler **bare-metal/VM `btrfs` veya `ext4` yerine `tmpfs`** üzerinde ve ayrıcalıksız `FAN_MARK_INODE` ile yapılmıştır; gerçek disk G/Ç'si, `name_to_handle_at(2)` ve `FAN_MARK_FILESYSTEM` maliyeti Fedora VM koşusunda (`run_vm_pocs.sh`) yeniden doğrulanacaktır.
- `poc_fanotify_unpriv` içindeki `cpu=35.2%–37.0%` değeri, tek süreçte hem **dosya üreten sentetik yazıcıyı** (`open/write/close/unlink`) hem **okuyucuyu** birlikte çalıştırdığı için yalnızca daemon CPU'su değildir; ayrı süreçli daemon CPU ölçümü VM benchmark'ında ayrıştırılacaktır.
- Faz 11 `llm_explainer_bench` alt süreç gecikmesi (`~10.6 ms`) CyroWall'un çevrimdışı süreç başlatma, ortam temizleme, `stdin`/`stdout` borulama ve çıktı doğrulama yükünü ölçer; çok gigabaytlık gerçek GGUF model ağırlığı (`Qwen2.5-1.5B`/`SmolLM2-1.7B`) ile soğuk başlatma ve çıkarım gecikmesi Fedora Workstation VM koşusunda ayrıca ölçülecektir (`VM-Pending`).
- Bu sonuçlara dayanarak ürünün "düşük kaynaklı" veya "tam performanslı" olduğu iddia edilmez; `docs/SUCCESS_METRICS.md` bütçeleri VM koşusuna kadar **kısmen doğrulanmış hipotez** olarak kalır.
