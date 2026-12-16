# CyroWall Olay Modeli ve Akış Sözleşmesi (`docs/EVENT_MODEL.md`)

**Faz:** 04 — Dosya olayı toplama  
**Şema sürümü:** `EVENT_SCHEMA_VERSION = 1` · `IPC_SCHEMA_VERSION = 1`  
**İlgili belgeler:** [ARCHITECTURE_OVERVIEW.md](./ARCHITECTURE_OVERVIEW.md) · [DATA_HANDLING.md](./DATA_HANDLING.md) · [FANOTIFY_LIMITATIONS.md](./FANOTIFY_LIMITATIONS.md) · [ADR-001](./adr/ADR-001-fanotify-ve-ebpf-sorumluluk-sinirlari.md) · [ADR-004](./adr/ADR-004-olay-tasmasi-ve-kuyruk-failsafe-politikasi.md) · [ADR-008](./adr/ADR-008-fanotify-permission-timeout-ve-daemon-kaybi-failsafe.md)

---

## 1. İki Ayrık Arayüz (Gözlem vs. İzin)

| Arayüz (`crates/cyrowall-platform/src/fanotify`) | Çekirdek Sınıfı | Kullanılan Modlar | Bloklama / Fail-Safe Sözleşmesi |
|---|---|---|---|
| **`NotificationEventStream`** (`LinuxFanotifyObserver`) | `FAN_CLASS_NOTIF` (`FAN_CLOEXEC \| FAN_NONBLOCK`) | `OBSERVE`, `ALERT_ONLY`, varsayılan `SUSPEND` | **Asla dosya G/Ç'sini bekletmez (`SR-FAIL-01`).** `sanitize_notify_mask()` tüm `FAN_*_PERM` bitlerini ayıklar. |
| **`PermissionEventGate`** (`GuardedPermissionGate`) | Ayrı opt-in arayüz (`FAN_CLASS_CONTENT`) | Yalnızca açık opt-in `SUSPEND` (`permission_gating = true`) | `OFF`/`OBSERVE`/`ALERT_ONLY` modlarında oluşturulamaz. Yanıt bütçesi `<= 50 ms`, eşzamanlılık sınırı (`permission_max_inflight`), süre/hata/doygunlukta **fail-open (`FAN_ALLOW`)** ve 5 sn'de `>= 3` zaman aşımında devre kesici (notify-only düşüşü). |

---

## 2. Normalize Edilmiş Olay Şeması (`EventEnvelope` v1)

Tanım: `crates/cyrowall-events/src/event.rs` (tüm alanlar sabit, `#[serde(deny_unknown_fields)]`, maksimum JSON boyutu `8192 B`). **Dosya içeriği alanı şemada yoktur (`DH-01`).**

| Alan | Tür | Amaç ve Güvenlik/Gizlilik Kuralı |
|---|---|---|
| `schema_version` | `u16` (`1`) | Sürüm uyumsuzluğu `CYROWALL-E2001` ile reddedilir. |
| `sequence_id` | `u64` | Monotonik olay sıra numarası. |
| `event.monotonic_ns` | `u64` | Kayan pencere ve hız hesaplamaları için monotonik saat (`CLOCK_MONOTONIC`). |
| `event.wall_time_ms` | `u64` | Denetim/görünüm için Unix epoch milisaniyesi. |
| `event.source` | `EventSource` | `fanotify_notify`, `fanotify_perm`, `ebpf_telemetry`, `synthetic_test`. |
| `event.kind` | `EventKind` | `close_write`, `modify`, `create`, `delete`, `moved_from`, `moved_to`, `open_perm`, `read_access` *(yalnızca opt-in canary `alert_on_read` için)*, `queue_overflow`, `canary_touched`, `process_exec`, `process_exit`. |
| `event.protected_root_label` | `String` (`1..=64 B`) | Kullanıcı seçimi korunan kökün redakte etiketi (yol ayırıcı/kontrol karakteri yasak). |
| `event.device_id` / `inode` | `Option<u64>` | Yoldan bağımsız dosya/fsid veya handle parmak izi kimliği. |
| `event.relative_path_root_only` | `Option<String>` (`<= 4096 B`) | Yalnızca root-only incident bağlamı için korunan köke göreli temizlenmiş yol; `RedactedAuditRecord` ve IPC bildirimlerinden çıkarılır (`DH-04`). |
| `event.process` | `Option<ProcessIdentity>` | Olay anında yakalanan süreç kimliği (`QueueOverflow` olayında `None`). |
| `event.is_canary` | `bool` | Canary dokunma bayrağı (Faz 05). |
| `event.canary_id` | `Option<String>` (`<= 64 B`) | Opak redakte canary kimliği (`cnr-...`); genel loglarda tam yol yerine taşınır (`DATA_HANDLING.md` §2). |
| `event.dropped_before` | `u64` | Bu olaydan önce gerçekleşen toplam çekirdek + kullanıcı alanı kaybı. |

### 2.1 `ProcessIdentity` ve Namespace / Güven Sınırları
- Alanlar: `pid`, `uid`, `gid`, `start_time_ticks` (`/proc/<pid>/stat` alan 22), `pidfd_verified`, `untrusted_comm` (`<= 64 B`, ANSI/kontrol karakterlerinden arındırılmış), `confidence` (`high`/`medium`/`low`/`unknown`), `namespace_isolation` (`host`/`flatpak`/`container`/`nested_pid_namespace`/`unresolved`).
- **`is_action_eligible()` kuralı:** `pid <= 1`, `start_time_ticks.is_none()`, `namespace_isolation == unresolved` veya `confidence ∈ {low, unknown}` durumlarında **`false`** döner; belirsiz/çevrilemeyen veya silinmiş/memfd ikilili süreçlere otomatik müdahale yapılmaz (`README.md` §4 #3 ve #5).
- **Sıcak yol önbelleği (`ProcessIdentityCache`):** Hard cap (`max_tracked_processes`, varsayılan `2048`), kısa monotonik TTL (`<= 2 s`) ve `(pid, start_time_ticks)` anahtarı ile PID reuse zehirlenmesini engeller; ikili SHA-256 sıcak yolda hesaplanmaz. Faz 07 müdahalesi öncesinde canlı `pidfd` + `start_time_ticks` yeniden doğrulanır.

---

## 3. Olay Maskesi ve Yol Güvenliği (`PathGuard`)

- **Seçilen gözlem maskesi (`ADR-001`):** `FAN_CLOSE_WRITE | FAN_MODIFY | FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO | FAN_ONDIR` (inode fallback'inde `+ FAN_EVENT_ON_CHILD`). Gürültülü salt-okunur maskeler (`FAN_OPEN`, `FAN_ACCESS`, `FAN_CLOSE_NOWRITE`) bilinçli olarak dışarıda tutulur.
- **Güvenilmeyen yol denetimi:** `DFID_NAME` dosya adları ve `/proc/self/fd/<fd>` sonuçları güvenilmeyen girdi sayılır; gömülü NUL, `..`, segment içi `/`, ve korunan kök dışına taşan symlink hedefleri reddedilip `unsafe_path_rejected` sayacına işlenir.
- **Erken dışlama ve görünürlük:** `/var/lib/cyrowall`, `/var/log/cyrowall`, `/run/cyrowall` ve kullanıcının `excluded_paths` dizinleri `FAN_MARK_IGNORE_SURV` (desteklenmezse `FAN_MARK_IGNORED_MASK` / kullanıcı alanı filtresi) ile dışlanır; `ignore_mark_mode`, `ignore_marks_installed` ve `ignore_excluded_events` sayaçları `FanotifyHealthSnapshot` ve `IpcResponse::Status` içinde açıkça raporlanır.

---

## 4. Fail-Safe Matrisi ve CLI/UI Görünürlüğü

| Durum | `OBSERVE` / `ALERT_ONLY` | `SUSPEND` (varsayılan notify) | `SUSPEND` + opt-in `permission_gating` | CLI / IPC Yansıması (`IpcResponse::Status`) |
|---|---|---|---|---|
| **`FAN_Q_OVERFLOW` veya iç kuyruk taşması** | İzleme sürer; G/Ç bloklanmaz | Otomatik `SUSPEND` geçici olarak `ALERT_ONLY` düzeyine düşer (`degraded_cooldown`) | Aynı + izin olayları fail-open | `health=degraded`, `kernel_overflow_total` / `userspace_dropped_total` + `CYROWALL-E4001` |
| **Permission deadline (`> 50 ms`) / doygunluk** | Kullanılmaz | Kullanılmaz | Anında `FAN_ALLOW` (fail-open); 5 sn'de `>= 3` aşım → devre kesici açılır, notify-only fallback | `health=degraded`/`observe_fallback`, `permission_timeouts_total` + `CYROWALL-E3002` |
| **Yetki eksikliği (`EPERM` → inode / `pidfd` yok)** | `InodeDirectory` / `/proc` fallback ile gözlem sürer | Otomatik `SUSPEND` `ALERT_ONLY` düzeyine düşer | Başlatılmaz | `health=observe_fallback`, `privilege_degraded=true`, `CYROWALL-E3001`/`CYROWALL-E3002` |
| **Daemon yeniden başlatma** | Yeniden başlangıç bayrağı görünür | Kurtarma/doğrulama tamamlanana kadar görünür | İşaretler yeniden kurulur | `restart_recovery_pending=true`, `CYROWALL-E3002:daemon_restarted_recovery_pending` |

---

## 5. Tanımlayıcı (FD) ve Bellek Sınırları

- Her ham çekirdek tanımlayıcısı (`fan_fd`, `meta.fd`, `FAN_EVENT_INFO_TYPE_PIDFD`) `crates/cyrowall-platform/src/fanotify/sys.rs` içinde derhal `std::os::fd::OwnedFd` içine alınır; her hata, parse hatası veya erken çıkış dalında RAII ile kapatılır.
- Olay okuma tamponu (`AlignedEventBuffer`, varsayılan `16 KiB`, `4 KiB..=64 KiB` arası yapılandırılabilir) başlangıçta bir kez ayrılır; sıcak yolda okuma başına dinamik bellek ayrımı yoktur.
- `dir_handles` (`<= 4096`), `ProcessIdentityCache` (`max_tracked_processes`) ve `BoundedRingQueue` (`event_queue_capacity`) sabit üst sınırlıdır.
