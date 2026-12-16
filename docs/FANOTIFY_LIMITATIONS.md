# CyroWall — `fanotify` Sınırlılıkları, Kör Noktalar ve Destek Sınırları (`docs/FANOTIFY_LIMITATIONS.md`)

**Faz:** 04 — Dosya olayı toplama  
**İlgili belgeler:** [EVENT_MODEL.md](./EVENT_MODEL.md) · [SUPPORT_MATRIX.md](./SUPPORT_MATRIX.md) · [POC_RESULTS.md](./POC_RESULTS.md) · [ADR-001](./adr/ADR-001-fanotify-ve-ebpf-sorumluluk-sinirlari.md)

> [!IMPORTANT]
> `fanotify` güçlü bir yerel Linux VFS olay kaynağıdır ancak mutlak görünürlük sağlamaz. Aşağıdaki tüm sınırlılıklar CyroWall tasarımına işlenmiş olup kullanıcıya veya durum çıktılarına gizlenmeden yansıtılır.

---

## 1. Yetki ve Çekirdek Kısıtları

1. **Ayrıcalıksız `fanotify` (`!CAP_SYS_ADMIN`) süreç PID'lerini sıfırlar (Fedora 45 doğrulandı):**
   - Faz 04 canlı entegrasyon testinde (`fanotify_live_linux.rs`, `uid=1000`, çekirdek `7.3.8-300.fc45.x86_64`) Linux çekirdeğinin ayrıcalıksız `FAN_CLASS_NOTIF` grubunda diğer süreçlerin oluşturduğu dosya olaylarında `meta.pid = 0` döndürdüğü doğrulandı.
   - **CyroWall davranışı:** `pid <= 0` olan her olay `AttributionConfidence::Unknown`, `NamespaceIsolation::Unresolved` ve `is_action_eligible() == false` olarak işaretlenir; asla tahmin yürütülmez. Gerçek koruma servisi (`cyrowalld.service`) bu nedenle `CAP_SYS_ADMIN` ile ayrıcalıklı sistem servisi olarak çalışır (`ADR-001`, `ADR-003`).
2. **Ayrıcalıksız `FAN_MARK_INODE` özyinelemesizdir:**
   - `FAN_MARK_FILESYSTEM` için `CAP_SYS_ADMIN` gerekir. `EPERM` durumunda `LinuxFanotifyObserver` `MarkScope::InodeDirectory` fallback'ine düşer, ancak bunu `privilege_degraded = true` ve `CYROWALL-E3001:privilege_inode_fallback` ile açıkça raporlar; yeni alt dizinlerin otomatik izlenmediğini gizlemez.
3. **`FAN_REPORT_PIDFD` (Linux 6.2+ ve `CAP_SYS_ADMIN`):**
   - Desteklenmediğinde veya `EPERM` alındığında otomatik olarak `/proc/<pid>/stat` (`starttime`) + `status` + `exe` fallback'ine geçilir ve `CYROWALL-E3002:fan_report_pidfd_unavailable` görünür raporlanır; güven düzeyi `High` yerine en fazla `Medium` olur.

---

## 2. Çekirdek Olay Semantiği ve Kör Noktalar

| Sınırlılık | Teknik Gerçek | Doğrulama | CyroWall Azaltımı |
|---|---|---|---|
| **Yazma birleştirme (coalescing)** | Aynı dosya üzerinde 100× `write()` + `close()` tek birleşik olay (`create\|modify\|close_write`) olarak gelir; bayt ofseti/içerik verilmez. | Faz 02 & 04 canlı test | Skorlama tek `write` sayısına değil, benzersiz dosya sayısına, `CloseWrite`/`MovedTo`/`Delete` kalıplarına ve canary tetiğine dayanır. |
| **`mmap(MAP_SHARED)` yazmaları** | Bellek eşlemeli yazmalar ve `msync()` `FAN_MODIFY` üretmez; yalnızca dosya kapatıldığında `FAN_CLOSE_WRITE` oluşur. | Faz 02 sandbox PoC | `CloseWrite` birincil sinyaldir; dosyayı uzun süre açık tutup `mmap` ile bozan süreç bilinen bir kör noktadır. |
| **Kapsam dışı hardlink** | `FAN_MARK_INODE` modunda korunan dizin dışındaki bir hardlink üzerinden yapılan değişiklikler görünmez. | Faz 02 sandbox PoC | Ayrıcalıklı daemon `FAN_MARK_FILESYSTEM` kullanır; yine de dış hardlink sınırı belgelenir. |
| **Çekirdek kuyruk taşması (`FAN_Q_OVERFLOW`)** | Varsayılan çekirdek kuyruğu `16.384` olayla sınırlıdır (`FAN_UNLIMITED_QUEUE` OOM riski nedeniyle yasak — `ADR-004`). | Faz 02 & 04 canlı test (`17.500` dosya patlaması) | `EventKind::QueueOverflow` üretilir, `health = degraded`, sayaç artar ve `SUSPEND` geçici olarak `ALERT_ONLY` düzeyine düşer. |
| **Kısa ömürlü süreçler** | Süreç olay okunmadan önce çıkarsa `/proc/<pid>` artık yoktur (`FAN_NOPIDFD` / `ENOENT`). | Faz 04 birim & canlı test | `AttributionConfidence::Unknown` + eylem dışı (`is_action_eligible() == false`); Faz 08 opsiyonel eBPF telemetrisi bu pencereyi daraltacaktır. |
| **Flatpak / Container / İç içe PID namespace** | Sandbox içindeki süreçlerin `NSpid:` derinliği `> 1` veya cgroup'u Flatpak/Podman/Docker işaretler; çevrilemeyen PID'ler oluşabilir. | Faz 04 birim testleri | `NamespaceIsolation::{Flatpak, Container, NestedPidNamespace, Unresolved}` etiketiyle açıkça işaretlenir; çevrilemeyenler `unknown` + eylem dışı kalır. |
| **`O_DIRECT` ve `io_uring` yazmaları** | VFS üzerinden geçerek `FAN_CLOSE_WRITE` üretmeleri beklenir ancak yüksek paralellikte olay patlaması yaratabilir; ext4/Btrfs üzerinde canlı doğrulama VM gerektirir. | **VM-Pending** (`02-TEKNIK-FIZIBILITE/poc/vm/`) | Sınırlı kuyruk + görünür `FAN_Q_OVERFLOW` + Faz 12 yük testleri. |
| **Ağ dosya sistemleri (NFS/SMB) ve FUSE** | Uzak istemci değişiklikleri veya bazı FUSE sürücüleri yerel VFS `fanotify` kancalarına düşmez. | Mimari sınır (`SUPPORT_MATRIX.md`) | MVP kapsamı dışında; yerel disk (Btrfs/ext4/XFS) hedeflenir. |
| **Symlink / TOCTOU ad yarışları** | `FAN_EVENT_INFO_TYPE_DFID_NAME` adları olay anındaki snapshot'tır; okuma anında dosya taşınmış/silinmiş olabilir. | Faz 04 `PathGuard` testleri | Tüm adlar güvenilmeyen girdi sayılır; `FAN_MARK_DONT_FOLLOW` kullanılır, `..`/NUL/dış symlink reddedilir, içerik hiç okunmaz. |

---

## 3. Erken Dışlama (`FAN_MARK_IGNORE_SURV`) ve Görünürlük Kaybı

- CyroWall kendi dizinlerini (`/var/lib/cyrowall`, `/var/log/cyrowall`, `/run/cyrowall`) ve kullanıcının açıkça seçtiği yüksek hacimli önbellek/derleme dizinlerini (`excluded_paths`) dışlayarak olay hacmini erken azaltır.
- Çekirdek `FAN_MARK_IGNORE_SURV` desteklemezse eski `FAN_MARK_IGNORED_MASK | FAN_MARK_IGNORED_SURV_MODIFY`, o da uygulanamazsa kullanıcı alanı kapsam filtresi devreye girer.
- Dışlanan dizin sayısı, aktif `ignore_mark_mode` ve kullanıcı alanında filtrelenen olay sayısı (`ignore_excluded_events`) asla gizlenmez; `FanotifyHealthSnapshot` ve `IpcResponse::Status` içinde raporlanır.

---

## 4. Senkron İzin Olayları (`FAN_OPEN_PERM`) Sınırı

- `OBSERVE`, `ALERT_ONLY` ve varsayılan `SUSPEND` modlarında `FAN_OPEN_PERM` **hiç kullanılmaz** (`ADR-008`).
- İleride açık kullanıcı opt-in'i ile `PermissionEventGate` etkinleştirilirse yanıt bütçesi `<= 50 ms` ile sınırlıdır; yavaşlama, kuyruk/eşzamanlılık doygunluğu veya daemon çökmesinde sistem **fail-open (`FAN_ALLOW`)** davranır. Bu bilinçli olarak kullanıcı erişilebilirliğini (`A1`) kilitlenme riskine (`T-04`) karşı korur.
