# KORU — Platform, Çekirdek ve Dosya Sistemi Destek Matrisi

**Faz:** 02 — Teknik fizibilite ve mimari PoC  
**Tarih:** 2026-12-09  
**İlgili belgeler:** [POC_RESULTS.md](./POC_RESULTS.md) · [SECURITY_REQUIREMENTS.md](./SECURITY_REQUIREMENTS.md) · [ADR-001](./adr/ADR-001-fanotify-ve-ebpf-sorumluluk-sinirlari.md)

> [!IMPORTANT]
> KORU hiçbir koşulda SELinux, Secure Boot veya kernel lockdown korumalarını devre dışı bırakmayı istemez veya önermez (`README.md` §4). Desteklenmeyen veya kısmi alanlar kullanıcıya açıkça bildirilir.

---

## 1. Hedef Platform ve Güvenlik Korumaları Matrisi

| Bileşen / Koşul | MVP Desteği | Davranış ve Sınır | Doğrulama Durumu |
|---|---|---|---|
| **Fedora Workstation (KDE Plasma, x86_64)** | **Birincil hedef** | `korud` (`systemd`) + `koru-agent` (`systemd --user`, D-Bus bildirimleri) + `koructl` | Sandbox'ta doğrulandı (Fedora 45, çekirdek `7.3.8`); VM canlı oturum `VM-Pending` |
| **Linux 6.2+ (`FAN_REPORT_PIDFD`, `FAN_MARK_IGNORE_SURV`)** | **Tam destek** | Olay anında çekirdek `pidfd` yakalanır; PID reuse yarışı en aza iner | `FAN_MARK_IGNORE_SURV` sandbox'ta OK; `FAN_REPORT_PIDFD` başlığı mevcut (`VM-Pending` `CAP_SYS_ADMIN` doğrulaması) |
| **Linux < 6.2 (`FAN_REPORT_PIDFD` yok)** | **Kısmi (Fallback)** | `/proc/<pid>/stat` (`starttime`) + UID + `exe` doğrulaması; güven düzeyi düşer, belirsizlikte `SUSPEND` yasak | Tasarım sabitlendi (ADR-001 / `SR-ID-01..03`) |
| **SELinux (`Enforcing`)** | **Tam destek (kapatılmaz)** | `fanotify` + `pidfd` + Unix socket + Btrfs snapshot için uygun etiket/politika (`Faz 13`); eBPF yüklenemezse `fanotify`-only fallback | `VM-Pending` (Fedora VM Enforcing doğrulaması) |
| **Secure Boot (`Enabled`) + Kernel Lockdown (`integrity`)** | **Tam destek (kapatılmaz)** | `fanotify`, `pidfd`, `cgroup.freeze`, Btrfs snapshot etkilenmez. CO-RE tracepoint eBPF normalde `integrity` altında çalışır; reddedilirse `fanotify`-only fallback | `VM-Pending` (VM `mokutil`/`lockdown` doğrulaması) |
| **Kernel Lockdown (`confidentiality`) veya BTF yok** | **Güvenli düşüş (`fanotify`-only)** | eBPF telemetrisi devre dışı bırakılır, `koructl status` içinde neden görünür raporlanır; dosya koruması `fanotify` ile sürer | Tasarım sabitlendi (ADR-001 / `SR-FAIL-04`) |

---

## 2. Dosya Sistemi ve İzolasyon Sınırları Matrisi

| Dosya Sistemi / Katman | `fanotify` İzleme | Btrfs Snapshot | Kısıtlar ve Kullanıcı Uyarısı |
|---|---|---|---|
| **Btrfs (ana subvolume, ör. `/home`)** | **Destekli** (`FAN_MARK_FILESYSTEM` + yol/subvolume kapsamı) | **Destekli (opsiyonel)** | Sadece RO snapshot; yedek değildir. Disk boş alan eşiği (`≥ %15`) denetlenir. |
| **Btrfs iç içe (nested) subvolume** | **Kısmi — açık kapsam gerekir** | **Snapshot'a DAHİL DEĞİL** | Btrfs üst subvolume snapshot'ı nested subvolume'u **boş dizin olarak** bırakır (`poc_btrfs_snapshot.sh` ile VM'de kanıtlanır). Kullanıcı kapsam eklerken uyarılır (`SR-FS-03`). |
| **ext4 / XFS (yerel disk)** | **Destekli** (`FAN_MARK_FILESYSTEM`) | **Desteklenmez** | Snapshot katmanı devre dışı; dosya koruma ve `ALERT_ONLY`/`SUSPEND` tam çalışır. |
| **Bind mount (aynı dosya sistemi)** | **Dikkat gerekir** | Üst subvolume'a bağlı | `FAN_MARK_MOUNT` yalnızca işaretlenen mount'u görür; **`FAN_MARK_FILESYSTEM`** tüm bind mount'ları kapsar (ADR-001). |
| **Ağ dosya sistemleri (NFS / SMB / CIFS)** | **Desteklenmez (MVP dışı)** | Desteklenmez | Sunucu taraflı/uzak istemci değişiklikleri yerel çekirdek `fanotify` olaylarına yansımaz; kullanıcı seçerse açık uyarı verilir. |
| **FUSE (`sshfs`, `gvfs`, `rclone`, `encfs`)** | **Desteklenmez / Kısmi** | Desteklenmez | FUSE kullanıcı alanı sürücüsü olayları yerel VFS ile sınırlıdır; güvenilir koruma vaat edilmez, kullanıcı uyarılır. |
| **OverlayFS / Container / Flatpak** | **Kısmi (kısıtlı atıf)** | Desteklenmez | Container/Flatpak içindeki işlemler kendi PID/mount namespace'lerinde çalışır; `korud` host PID'ini görür ancak yol/cgroup bağlamı sandbox sınırını işaretler (`SR-ATTR-03`). |

---

## 3. `fanotify` Bilinen Kör Noktaları ve Tasarım Azaltımları

| Kör Nokta / Davranış | Gözlem / Teknik Gerçek | Doğrulama | KORU Tasarım Azaltımı |
|---|---|---|---|
| **Per-`write()` ayrıntısı yok (birleştirme)** | 100× `write()` + `close()` tek olayda birleşir (`create\|modify\|close_write`), bayt aralığı/ofset verilmez | **Sandbox'ta ölçüldü** | Skorlama tek `write` sayısına değil, **farklı dosya sayısı**, `FAN_CLOSE_WRITE`, `FAN_MOVED_TO`, `FAN_DELETE` ve canary tetiğine dayanır. |
| **`mmap(MAP_SHARED)` yazmaları** | `mmap` bellek yazmaları ve `msync()` **`FAN_MODIFY` üretmez**; yalnızca fd kapandığında `FAN_CLOSE_WRITE` oluşur | **Sandbox'ta ölçüldü** | `FAN_CLOSE_WRITE` ana sinyaldir; dosyayı uzun süre açık tutup `mmap` ile bozan süreç bir kör noktadır ve açıkça belgelenir. |
| **Dışarıdan hardlink ile değiştirme** | `FAN_MARK_INODE` dizin işareti dış hardlink yazmasını **kaçırır (`total=0`)** | **Sandbox'ta ölçüldü** | Ayrıcalıklı daemon `FAN_MARK_FILESYSTEM` + inode/kapsam çözümlemesi kullanır; yine de kapsam dışı hardlink sınırı belgelenir. |
| **`FAN_MARK_INODE` özyinelemesizliği** | Yeni açılan alt dizinlerde olay kaçırılır (`total=0`) | **Sandbox'ta ölçüldü** | Ayrıcalıklı daemon `FAN_MARK_FILESYSTEM` + korunan kök prefix/subvolume filtresi + `FAN_MARK_IGNORE_SURV` kullanır. |
| **`io_uring` dosya yazmaları** | Modern Linux'ta `io_uring` VFS yolundan (`vfs_write`/`close`) geçerek `FAN_CLOSE_WRITE` üretir; ancak yüksek paralellikte olay patlaması ve kısa gecikme yaratır | **VM-Pending** (Faz 02/12) | Sınırlı kuyruk + `FAN_Q_OVERFLOW` görünür alarmı + `FAN_MARK_FILESYSTEM`. |
| **`O_DIRECT` yazmaları** | Sayfa önbelleğini atlar ancak VFS `write`/`close` kancalarından geçtiği için ext4/Btrfs üzerinde `FAN_MODIFY`/`FAN_CLOSE_WRITE` beklenir | **VM-Pending** (`poc_fanotify_priv.c`) | VM'de ext4 loopback üzerinde doğrulanacak. |
| **Dizin/dosya adı güvenilmezliği** | `FAN_REPORT_DFID_NAME` ile gelen adlar kullanıcı kontrollü ve yarışa açık (rename TOCTOU) | Çekirdek tasarımı | Tüm adlar güvenilmeyen girdi sayılır; dahili işlemler `openat2`/`O_NOFOLLOW` ile yapılır (`SR-FS-02`). |
