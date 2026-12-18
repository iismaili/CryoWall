# CyroWall — Platform, Çekirdek ve Dosya Sistemi Destek Matrisi

**Faz:** 02 — Teknik fizibilite (Faz 08 eBPF, Faz 09 Btrfs snapshot ve Faz 13 RPM/SELinux paketleme ile güncellendi)  
**Tarih:** 2026-12-18  
**İlgili belgeler:** [POC_RESULTS.md](./POC_RESULTS.md) · [EBPF_SUPPORT.md](./EBPF_SUPPORT.md) · [SNAPSHOT_AND_RECOVERY.md](./SNAPSHOT_AND_RECOVERY.md) · [SECURITY_REQUIREMENTS.md](./SECURITY_REQUIREMENTS.md) · [ADR-001](./adr/ADR-001-fanotify-ve-ebpf-sorumluluk-sinirlari.md) · [ADR-006](./adr/ADR-006-btrfs-snapshot-kapsami-ve-restore-ux.md) · [ADR-012](./adr/ADR-012-ebpf-telemetri-kapsami-hacim-filtreleri-ve-ek-baglam.md)

> [!IMPORTANT]
> CyroWall hiçbir koşulda SELinux, Secure Boot veya kernel lockdown korumalarını devre dışı bırakmayı istemez veya önermez (`README.md` §4). Desteklenmeyen veya kısmi alanlar kullanıcıya açıkça bildirilir.

---

## 1. Hedef Platform ve Güvenlik Korumaları Matrisi

| Bileşen / Koşul | MVP Desteği | Davranış ve Sınır | Doğrulama Durumu |
|---|---|---|---|
| **Fedora Workstation (KDE Plasma, x86_64)** | **Birincil hedef** | `cyrowalld` (`systemd`) + `cyrowall-agent` (`systemd --user`, D-Bus bildirimleri) + `cyrowallctl` | Sandbox'ta doğrulandı (Fedora 45, çekirdek `7.3.8`); VM canlı oturum `VM-Pending` |
| **Linux 6.2+ (`FAN_REPORT_PIDFD`, `FAN_MARK_IGNORE_SURV`)** | **Tam destek** | Olay anında çekirdek `pidfd` yakalanır; PID reuse yarışı en aza iner | `FAN_MARK_IGNORE_SURV` sandbox'ta OK; `FAN_REPORT_PIDFD` başlığı mevcut (`VM-Pending` `CAP_SYS_ADMIN` doğrulaması) |
| **Linux < 6.2 (`FAN_REPORT_PIDFD` yok)** | **Kısmi (Fallback)** | `/proc/<pid>/stat` (`starttime`) + UID + `exe` doğrulaması; güven düzeyi düşer, belirsizlikte `SUSPEND` yasak | Tasarım sabitlendi (ADR-001 / `SR-ID-01..03`) |
| **SELinux (`Enforcing`)** | **Tam destek (kapatılmaz)** | Paketli `cyrowall.pp` (`packaging/selinux/cyrowall.{te,fc}`): `fanotify` + `pidfd` + `AF_UNIX` soket + Btrfs snapshot bağlamları, sıfır TCP/UDP izni; opsiyonel eBPF için `cyrowall_enable_ebpf` boolean'ı (varsayılan `off`) | Modül `checkmodule`/`semodule_package` ile derlendi ve RPM'e paketlendi; canlı Fedora VM `Enforcing` AVC doğrulaması `VM-Pending` (`scripts/run_vm_packaging_tests.sh`) |
| **Secure Boot (`Enabled`) + Kernel Lockdown (`integrity`)** | **Tam destek (kapatılmaz)** | `fanotify`, `pidfd`, `cgroup.freeze`, Btrfs snapshot etkilenmez. CO-RE tracepoint eBPF normalde `integrity` altında çalışır; reddedilirse `fanotify`-only fallback | `VM-Pending` (VM `mokutil`/`lockdown` doğrulaması) |
| **Kernel Lockdown (`confidentiality`) veya BTF yok** | **Güvenli düşüş (`fanotify`-only)** | eBPF telemetrisi devre dışı bırakılır, `cyrowallctl status` içinde neden görünür raporlanır; dosya koruması `fanotify` ile sürer | Tasarım sabitlendi (ADR-001 / `SR-FAIL-04`) |

---

## 2. Dosya Sistemi ve İzolasyon Sınırları Matrisi

| Dosya Sistemi / Katman | `fanotify` İzleme | Btrfs Snapshot | Kısıtlar ve Kullanıcı Uyarısı |
|---|---|---|---|
| **Btrfs (ana subvolume, ör. `/home`)** | **Destekli** (`FAN_MARK_FILESYSTEM` + yol/subvolume kapsamı) | **Destekli (opsiyonel, Faz 09)** | Yalnızca RO snapshot (`-r`) ve önceden yapılandırılmış subvolume'lar; yedek değildir. Disk boş alan eşiği (`>= %15` ve `>= 1024 MiB`), `0700 root:root` izolasyonu, `ionice -c 3` / `IOWeight=10` ve 2 aşamalı manuel restore planı uygulanır. Salt-okunur `statfs(2)` + sandbox simülatörü doğrulandı; canlı loopback Btrfs VM koşusu `VM-Pending` (`scripts/run_vm_btrfs_tests.sh`). |
| **Btrfs iç içe (nested) subvolume** | **Kısmi — açık kapsam gerekir** | **Snapshot'a DAHİL DEĞİL** | Btrfs üst subvolume snapshot'ı nested subvolume'u **boş dizin (stub) olarak** bırakır (`SR-FS-03`). CyroWall `ino == 256` + `btrfs subvolume list -o` ile tarayıp katalog/CLI/kurtarma planında uyarır; canlı loopback doğrulaması `scripts/run_vm_btrfs_tests.sh` (`VM-Pending`). |
| **ext4 / XFS (yerel disk)** | **Destekli** (`FAN_MARK_FILESYSTEM`) | **Desteklenmez** | Snapshot katmanı devre dışı; dosya koruma ve `ALERT_ONLY`/`SUSPEND` tam çalışır. |
| **Bind mount (aynı dosya sistemi)** | **Dikkat gerekir** | Üst subvolume'a bağlı | `FAN_MARK_MOUNT` yalnızca işaretlenen mount'u görür; **`FAN_MARK_FILESYSTEM`** tüm bind mount'ları kapsar (ADR-001). |
| **Ağ dosya sistemleri (NFS / SMB / CIFS)** | **Desteklenmez (MVP dışı)** | Desteklenmez | Sunucu taraflı/uzak istemci değişiklikleri yerel çekirdek `fanotify` olaylarına yansımaz; kullanıcı seçerse açık uyarı verilir. |
| **FUSE (`sshfs`, `gvfs`, `rclone`, `encfs`)** | **Desteklenmez / Kısmi** | Desteklenmez | FUSE kullanıcı alanı sürücüsü olayları yerel VFS ile sınırlıdır; güvenilir koruma vaat edilmez, kullanıcı uyarılır. |
| **OverlayFS / Container / Flatpak** | **Kısmi (kısıtlı atıf)** | Desteklenmez | Container/Flatpak içindeki işlemler kendi PID/mount namespace'lerinde çalışır; `cyrowalld` host PID'ini görür ancak yol/cgroup bağlamı sandbox sınırını işaretler (`SR-ATTR-03`). |

---

## 3. `fanotify` Bilinen Kör Noktaları ve Tasarım Azaltımları

| Kör Nokta / Davranış | Gözlem / Teknik Gerçek | Doğrulama | CyroWall Tasarım Azaltımı |
|---|---|---|---|
| **Per-`write()` ayrıntısı yok (birleştirme)** | 100× `write()` + `close()` tek olayda birleşir (`create\|modify\|close_write`), bayt aralığı/ofset verilmez | **Sandbox'ta ölçüldü** | Skorlama tek `write` sayısına değil, **farklı dosya sayısı**, `FAN_CLOSE_WRITE`, `FAN_MOVED_TO`, `FAN_DELETE` ve canary tetiğine dayanır. |
| **`mmap(MAP_SHARED)` yazmaları** | `mmap` bellek yazmaları ve `msync()` **`FAN_MODIFY` üretmez**; yalnızca fd kapandığında `FAN_CLOSE_WRITE` oluşur | **Sandbox'ta ölçüldü** | `FAN_CLOSE_WRITE` ana sinyaldir; dosyayı uzun süre açık tutup `mmap` ile bozan süreç bir kör noktadır ve açıkça belgelenir. |
| **Dışarıdan hardlink ile değiştirme** | `FAN_MARK_INODE` dizin işareti dış hardlink yazmasını **kaçırır (`total=0`)** | **Sandbox'ta ölçüldü** | Ayrıcalıklı daemon `FAN_MARK_FILESYSTEM` + inode/kapsam çözümlemesi kullanır; yine de kapsam dışı hardlink sınırı belgelenir. |
| **`FAN_MARK_INODE` özyinelemesizliği** | Yeni açılan alt dizinlerde olay kaçırılır (`total=0`) | **Sandbox'ta ölçüldü** | Ayrıcalıklı daemon `FAN_MARK_FILESYSTEM` + korunan kök prefix/subvolume filtresi + `FAN_MARK_IGNORE_SURV` kullanır. |
| **`io_uring` dosya yazmaları** | Modern Linux'ta `io_uring` VFS yolundan (`vfs_write`/`close`) geçerek `FAN_CLOSE_WRITE` üretir; ancak yüksek paralellikte olay patlaması ve kısa gecikme yaratır | **VM-Pending** (Faz 02/12) | Sınırlı kuyruk + `FAN_Q_OVERFLOW` görünür alarmı + `FAN_MARK_FILESYSTEM`. |
| **`O_DIRECT` yazmaları** | Sayfa önbelleğini atlar ancak VFS `write`/`close` kancalarından geçtiği için ext4/Btrfs üzerinde `FAN_MODIFY`/`FAN_CLOSE_WRITE` beklenir | **VM-Pending** (`poc_fanotify_priv.c`) | VM'de ext4 loopback üzerinde doğrulanacak. |
| **Dizin/dosya adı güvenilmezliği** | `FAN_REPORT_DFID_NAME` ile gelen adlar kullanıcı kontrollü ve yarışa açık (rename TOCTOU) | Çekirdek tasarımı | Tüm adlar güvenilmeyen girdi sayılır; dahili işlemler `openat2`/`O_NOFOLLOW` ile yapılır (`SR-FS-02`). |

---

## 4. Opsiyonel eBPF Telemetri Çekirdek Uyumluluk Matrisi (Faz 08)

| Çekirdek / Ortam Koşulu | eBPF Durumu | Davranış ve Teşhis (`cyrowalld --probe` / `IpcResponse::Status`) | Doğrulama Durumu |
|---|---|---|---|
| **Linux `6.2+` (Fedora 41–45, BTF + `libbpf.so.1`, `CAP_BPF` + `CAP_PERFMON`, `lockdown=none\|integrity`)** | **Tam destek (opsiyonel)** | `sched_process_{fork,exec,exit}` + opsiyonel `renameat2`/`openat2`/`connect` tracepoint'leri `1 MiB` ringbuf ile aktif; `Dual MIT/GPL` ELF ön-doğrulaması zorunlu | Sandbox'ta `probe`/ABI/ELF/sim/fallback doğrulandı (`7.3.8`); canlı BPF verifier yüklemesi `VM-Pending` (`scripts/run_vm_ebpf_matrix.sh`) |
| **Linux `5.8` – `6.1` (BTF + `BPF_MAP_TYPE_RINGBUF` var)** | **Destekli (kısmi opsiyonel hook)** | Temel `sched` tracepoint'leri çalışır; çekirdekte olmayan opsiyonel syscall tracepoint'leri uyarıyla atlanır (`skipped_optional_hooks`) | Uyumluluk mantığı birim/entegrasyon testiyle doğrulandı; canlı çekirdek matrisi `VM-Pending` |
| **Linux `< 5.8` (ör. `5.4 LTS`)** | **Güvenli düşüş (`fanotify`-only)** | `BPF_MAP_TYPE_RINGBUF` yok; `CYROWALL-E3002:ebpf_kernel_unsupported_fallback` raporlanır, daemon bozulmadan `fanotify` ile sürer | Birim/entegrasyon testiyle doğrulandı |
| **BTF yok (`/sys/kernel/btf/vmlinux` eksik) veya `CONFIG_DEBUG_INFO_BTF` kapalı** | **Güvenli düşüş (`fanotify`-only)** | `CYROWALL-E3002:ebpf_btf_unavailable_fallback` veya `ebpf_kconfig_missing_fallback` raporlanır | Birim/entegrasyon testiyle doğrulandı |
| **Kernel Lockdown = `confidentiality`** | **Güvenli düşüş (`fanotify`-only)** | Lockdown kesinlikle kapatılmaz; `CYROWALL-E3002:ebpf_lockdown_confidentiality_fallback` raporlanır | Birim testiyle doğrulandı; VM doğrulaması `VM-Pending` |
| **Eksik `CAP_BPF` / `CAP_PERFMON` veya `unprivileged_bpf_disabled=2`** | **Güvenli düşüş (`fanotify`-only)** | `CYROWALL-E3001:ebpf_missing_cap_bpf_perfmon` raporlanır; `fanotify` koruması devam eder | Canlı sandbox `cyrowalld --probe` ve `--observe-ms` E2E ile doğrulandı |
| **SELinux `Enforcing` veya BPF Verifier reddi** | **Güvenli düşüş (`fanotify`-only)** | SELinux kapatılmaz; `CYROWALL-E3002:ebpf_verifier_rejected` + errno özeti loglanır, açık kalan tüm link/FD'ler RAII ile temizlenir | Hata yolu/temizlik mantığı testli; Fedora VM SELinux Enforcing koşusu `VM-Pending` |
