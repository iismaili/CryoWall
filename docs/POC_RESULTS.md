# CyroWall — Faz 02 Teknik Fizibilite ve PoC Sonuçları

**Faz:** 02 — Teknik fizibilite ve mimari PoC  
**Tarih:** 2026-12-09  
**Durum:** Kısmi doğrulandı — Sandbox PoC'leri ölçüldü; ayrıcalıklı/VM testleri için tekrarlanabilir harness hazır (`02-TEKNIK-FIZIBILITE/poc/vm/run_vm_pocs.sh`)  
**İlgili belgeler:** [BENCHMARK_REPORT.md](./BENCHMARK_REPORT.md) · [SUPPORT_MATRIX.md](./SUPPORT_MATRIX.md) · [DECISION_LOG.md](./DECISION_LOG.md)

> [!IMPORTANT]
> Bu belge **gerçekten çalıştırılıp gözlemlenen sandbox sonuçları** ile **henüz tek kullanımlık Fedora VM'de çalıştırılmamış ayrıcalıklı testleri** kesin olarak ayırır. Çalıştırılmayan hiçbir VM testi "geçti" olarak işaretlenmemiştir.

---

## 1. Test Ortamı Özeti

| Özellik | Sandbox Ortamı (Ölçüldü) | Hedef Referans VM (VM-Pending) |
|---|---|---|
| **Dağıtım** | Fedora Linux 45 (KDE Plasma Desktop Edition) | Fedora Workstation (KDE Plasma) tek kullanımlık VM |
| **Çekirdek** | `7.3.8-300.fc45.x86_64` (`#1 SMP PREEMPT_DYNAMIC`) | Fedora varsayılan çekirdek (Linux 6.2+ / 7.x) |
| **Dosya sistemi** | `tmpfs` (`/tmp/cyrowall-poc-*`) | `btrfs` (root/home) + loopback `ext4`/`btrfs` |
| **Yetki düzeyi** | Standart kullanıcı (`uid=1000`, `CAP_SYS_ADMIN`/`CAP_BPF` yok) | VM içi `root` + dar capability (`systemd` unit) |
| **BTF / Başlıklar** | `/sys/kernel/btf/vmlinux` mevcut (`7.03 MiB`), `linux/fanotify.h`, `linux/pidfd.h` mevcut | Aynı + `clang`, `bpftool`, `libbpf-devel`, `rustc`/`cargo` |
| **SELinux / Lockdown / SB** | Sandbox içinde `Disabled` / dosya erişilemez | SELinux `Enforcing`, Secure Boot & kernel lockdown açıkken test |

---

## 2. Sandbox'ta Doğrulanan PoC Sonuçları (Ölçüldü)

### 2.1 `fanotify` Yetki Gereksinimleri, İşaretler, Kör Noktalar ve Taşma (`poc_fanotify_unpriv.c`)
- **Komut:** `gcc -O2 -Wall -Wextra -o poc_fanotify_unpriv 02-TEKNIK-FIZIBILITE/poc/poc_fanotify_unpriv.c && ./poc_fanotify_unpriv`
- **Gözlemlenen sonuçlar:**
  - `fanotify_init(FAN_CLASS_NOTIF | FAN_REPORT_DFID_NAME)`: **OK** (ayrıcalıksız çalışır, yalnızca `FAN_MARK_INODE`).
  - `fanotify_init(FAN_CLASS_NOTIF)` (FID olmadan), `FAN_REPORT_PIDFD` ve `FAN_CLASS_CONTENT` (`FAN_OPEN_PERM`): **`EPERM (errno=1)`** — `CAP_SYS_ADMIN` zorunlu.
  - `FAN_MARK_MOUNT` ve `FAN_MARK_FILESYSTEM`: **`EPERM (errno=1)`** — `CAP_SYS_ADMIN` zorunlu.
  - `FAN_MARK_IGNORE_SURV`: **OK** (Linux 6.0+ ignore mark çekirdek tarafından destekleniyor).
  - **Yazma ayrıntı düzeyi (100× `write()` + 1× `close()`):** Tek bir birleşik olay (`total=1, create=1, modify=1, close_write=1`). Çekirdek aynı inode olaylarını tek olayda birleştirir; `fanotify` her `write(2)` çağrısını veya bayt aralığını vermez.
  - **`FAN_EVENT_ON_CHILD` zorunluluğu:** Dizin inode işaretinde `FAN_EVENT_ON_CHILD` eklenmeden alt dosya `FAN_MODIFY`/`FAN_CLOSE_WRITE` olayları gelmez (ilk koşuda `modify=0, close_write=0` görülerek doğrulandı).
  - **`mmap(MAP_SHARED)` + `msync` kör noktası:** `total=1, modify=0, close_write=1` — `mmap` yazmaları **`FAN_MODIFY` üretmez**, yalnızca dosya tanıtıcısı kapandığında `FAN_CLOSE_WRITE` oluşur. Dosyayı açık tutan `mmap` saldırısı `FAN_MODIFY` için kördür.
  - **Dışarıdan hardlink yazması:** Dizin inode işareti ile `total=0` — tamamen kaçırıldı (filesystem düzeyinde `FAN_MARK_FILESYSTEM` + kapsam çözümleme gereksinimi).
  - **Alt dizin (özyinelemesiz):** Dizin inode işareti ile `total=0` — `FAN_MARK_INODE` özyinelemeli değildir; daemon `FAN_MARK_FILESYSTEM` + yol/subvolume filtresi kullanmalıdır.
  - **Kuyruk taşması (`FAN_Q_OVERFLOW`):** 20.000 benzersiz dosya oluşturulup okuma durdurulduğunda **`read=16385, overflow_events=1`** (varsayılan `max_queued_events=16384` + 1 `FAN_Q_OVERFLOW` olayı) deterministik olarak yakalandı.

### 2.2 `pidfd` Kimlik Doğrulama, Çıkış Yarışı, Stop-Ownership, Self-`SIGCONT` ve Fan-Out (`poc_pidfd_stop.c`)
- **Komut:** `gcc -O2 -Wall -Wextra -o poc_pidfd_stop 02-TEKNIK-FIZIBILITE/poc/poc_pidfd_stop.c && ./poc_pidfd_stop`
- **Gözlemlenen sonuçlar:**
  - **`pidfd_open` + `pidfd_send_signal` (`SIGSTOP`/`SIGCONT`):** `rc=0`, `/proc/<pid>/status` durumu `S -> T -> S` geçişi doğrulandı.
  - **PID reuse / çıkış yarışı:** Süreç sonlanıp `waitpid` ile toplandıktan sonra eski `pidfd` ile `pidfd_send_signal(sig=0)` **`errno=3 (ESRCH)`** döndürdü; aynı PID başka sürece atansa bile yanlış sürece sinyal gitmez.
  - **Stop-ownership ayrımı:**
    - Dışarıdan durdurulmuş süreç (`State: T`, `TracerPid: 0`, CyroWall incident yok) → `REFUSE_NOT_CYROWALL_OWNED`.
    - `ptrace` ile durdurulmuş süreç (`State: t`, `TracerPid: 54`) → `AMBIGUOUS_TRACER_PRESENT_REQUIRE_CONFIRM`.
  - **Aynı-UID saldırgan self-`SIGCONT` kanıtı (`T-07` / ADR-010):** Durdurma anında `14 bayt` yazan süreç, aynı-UID kardeş sürecin `kill(worker, SIGCONT)` çağrısından 60 ms sonra **`43 bayt`** yazmaya devam etti (`state_now=S`). **`SIGSTOP` tek başına aynı-UID saldırgan tarafından anında aşılabilir.**
  - **Çok süreçli fan-out (4 işçi, 1 durdurma):** Durdurulan `worker[0]` `5/40` dosyada kaldı; durdurulmayan `workers[1..3]` **`120/120`** dosyayı yazmaya devam etti. (MVP'de skorlama cgroup/oturum bazında toplulaştırılır, eylem sınırları ADR-010 ve `SR-RESP-05`'te belgelenir.)

### 2.3 Kaynak Atfı Maliyeti ve Sahtecilik Belirteçleri (`poc_attribution_bench.py`)
- **Komut:** `python3 02-TEKNIK-FIZIBILITE/poc/poc_attribution_bench.py` (+ 20 MiB sentetik dosya SHA-256 ölçümü)
- **Gözlemlenen sonuçlar (1 warmup + 5 koşu × 200 yineleme):**
  - **Sıcak yol kimlik doğrulaması (`pidfd_open` + `/proc/<pid>/stat` `starttime` + `uid`):** p50 `49.6–95.7 µs`, p95 `73.3–271.1 µs` (Python üst yükü dahil; Rust'ta daha düşük beklenir, Faz 04'te yeniden ölçülür).
  - **Tam kaynak atfı (`exe` + SHA-256 + `cgroup` + `ns/pid` + 5 seviye üst zincir):**
    - Küçük ikili (`11.5 KiB` `python3` başlatıcısı): p50 `210.3–232.3 µs`, p95 `349.0–690.2 µs`.
    - Gerçekçi boyutlu **20 MiB ikili SHA-256:** **p50 `37.70 ms`, max `37.80 ms`** (5 koşu).
    - **Mimari sonuç:** `exe` SHA-256, üst zincir yürüyüşü, `cgroup`/`ns` çözümleme ve yorumlayıcı analizi **kesinlikle sıcak yol dışında** (sınırlı kuyruk + `(dev, inode, mtime, size)` önbelleğiyle) çalışmalıdır.
  - **Sahtecilik belirteçleri:** `prctl(PR_SET_NAME, "rsync")` → `comm='rsync'` iken `real_exe='/usr/bin/python3.15'` (`mismatch=True, interpreter=True`) yakalandı; çalışırken silinen ikili → `'/tmp/.../ephemeral_bin (deleted)'` (`flagged_deleted=True`) yakalandı.

### 2.4 Acil Kurtarma Günlüğü, Kurcalama Tespiti ve IPC (`poc_emergency_and_ipc.py`)
- **Komut:** `python3 02-TEKNIK-FIZIBILITE/poc/poc_emergency_and_ipc.py`
- **Gözlemlenen sonuçlar:**
  - Write-ahead SHA-256 hash zincirli JSONL günlüğü (`fsync`) ile daemon çalışmıyorken `emergency-status` açık `SUSPENDED` kaydını `/proc` kimliğiyle doğruladı (`journal_ok=True, identity_match=True, state=T`) ve onaylı `emergency-resume` süreci `S` durumuna döndürdü.
  - Günlükte 1 baytlık değişiklik (`inc-0001` → `inc-9999`) **`record_hash tamper detected at line 1 -> REFUSE_SIGNAL`** ile yakalandı.
  - `starttime` uyuşmazlığı (`PID reuse`) **`mismatch_detected=True -> REFUSE_SIGNAL`** ile reddedildi.
  - Unix domain socket `SO_PEERCRED` (`pid`, `uid`), 4096 B mesaj boyutu tavanı (`MSG_TOO_LARGE`), UID başına hız sınırı (`RATE_LIMITED`) ve redakte bildirim özeti (tam dosya yolu yok) doğrulandı.

### 2.5 En Az Yetkili `systemd` Servis Taslağı (`cyrowalld.service.draft`)
- **Komut:** `systemd-analyze security --offline=yes cyrowalld.service`
- **Gözlemlenen sonuç:** **`Overall exposure level for cyrowalld.service: 2.1 OK :-)`** (`PrivateNetwork=yes`, `ProtectSystem=strict`, `NoNewPrivileges=yes`, `MemoryHigh=40M`, `MemoryMax=64M`, `CPUQuota=25%`, `WatchdogSec=30s`, `Restart=on-failure`, dar `CapabilityBoundingSet`).

---

## 3. Ayrıcalıklı / Tek Kullanımlık Fedora VM Testleri (`VM-Pending`)

Aşağıdaki deneyler sandbox'ta `CAP_SYS_ADMIN`/`CAP_BPF`/loopback-mount/toolchain yokluğu nedeniyle henüz çalıştırılmamıştır; tamamı `02-TEKNIK-FIZIBILITE/poc/vm/run_vm_pocs.sh` içine tek komutla koşulabilir ve derleme/sözdizimi doğrulanmış şekilde paketlenmiştir:

| Test | Dosya | Neden VM Gerekli? | Durum |
|---|---|---|---|
| `FAN_REPORT_PIDFD` (Linux 6.2+) + kısa ömürlü süreç yarışı | `poc/vm/poc_fanotify_priv.c` | `CAP_SYS_ADMIN` | **VM-Pending** |
| `FAN_OPEN_PERM` p50/p95/p99, 20 ms stall etkisi, daemon çökmesi fd-kapanış fail-open | `poc/vm/poc_fanotify_priv.c` | `CAP_SYS_ADMIN` + mount | **VM-Pending** |
| `FAN_MARK_MOUNT` / `FAN_MARK_FILESYSTEM` + `O_DIRECT` (ext4/btrfs) | `poc/vm/poc_fanotify_priv.c` | `CAP_SYS_ADMIN` + loopback ext4 | **VM-Pending** |
| Btrfs subvolume, nested subvolume sınırı, RO flag, ENOSPC, `0700 root:root` | `poc/vm/poc_btrfs_snapshot.sh` | `CAP_SYS_ADMIN` + `btrfs` mount | **VM-Pending** |
| `cgroup.freeze` vs `SIGSTOP` (aynı-UID `SIGCONT` ve fan-out) | `poc/vm/poc_cgroup_freeze.sh` | Yazılabilir cgroup v2 (`root`) | **VM-Pending** |
| eBPF CO-RE derleme & yükleme (`sched_process_exec`/`exit`/`renameat2`), ringbuf drop, SELinux/Secure Boot/lockdown uyumu | `poc/vm/poc_ebpf_core.bpf.c` | `clang`, `bpftool`, `CAP_BPF`/`CAP_PERFMON` | **VM-Pending** |
| `libbpf CO-RE` vs `Aya` gerçek derleme/ikili boyut kıyaslaması | `ADR-002` + VM koşusu | `rustc`/`cargo` + `clang`/`bpftool` | **VM-Pending** |
| `polkit` yetkilendirme + `systemd --user` ajan + `WatchdogSec` / orphaned-incident | `ADR-003`, `ADR-007` | Canlı `systemd` + `polkitd` oturumu | **VM-Pending** |
| `files-lost-before-stop` simülatörü (50 & 200 dosya/s, canary vs canary'siz) | VM benchmark koşusu | Tam `FAN_REPORT_PIDFD` + `SUSPEND` hattı | **VM-Pending** |
