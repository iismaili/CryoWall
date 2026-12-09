# KORU Mimari Genel Bakış (`docs/ARCHITECTURE_OVERVIEW.md`)

Faz 02 PoC/ADR kararları (`ADR-001`..`ADR-004`, `ADR-007`..`ADR-010`) ve Faz 03 Rust workspace sınırları doğrultusunda güncel bileşen mimarisi:

```text
 Linux filesystem events                      Process / syscall telemetry
        |                                                  |
        v                                                  v
 +-------------------------------------------------------------------+
 |  crates/koru-platform  (feature flags: fanotify, ebpf, btrfs)     |
 |  - FanotifyObserver (notify default; perm opt-in per ADR-008)     |
 |  - EbpfTelemetryAdapter (optional libbpf CO-RE, ADR-001/002)      |
 |  - BtrfsSnapshotAdapter (optional RO recovery aid, not backup)    |
 +-------------------------------------------------------------------+
                                |
                                v  (bounded EventEnvelope v1)
 +-------------------------------------------------------------------+
 |  crates/koru-events  (versioned schemas + sanitization/redaction) |
 |  - EventEnvelope (<= 8192 B), IpcFrame (<= 4096 B, ADR-003)       |
 |  - RedactedIncidentSummary, control-char/ANSI/secret redaction    |
 +-------------------------------------------------------------------+
                                |
                                v
 +-------------------------------------------------------------------+
 |  crates/koru-core  (policy, config, bounded hot-path primitives)  |
 |  - KoruConfig v1 + v0->v1 safe migration (default: ALERT_ONLY)    |
 |  - BoundedRingQueue + BoundedProcessMap (monotonic TTL + drops)   |
 |  - KoruError / ErrorCode catalog (KORU-E1001..E6002)              |
 |  - RedactedAuditRecord + tracing JSON structured logging          |
 |  - SandboxRoot (synthetic-only test path isolation guard)         |
 +-------------------------------------------------------------------+
          |                                   |
          v                                   v
 +------------------------------+    +-------------------------------+
 |  crates/korud (privileged)   |    |  crates/koructl (local CLI)   |
 |  - Systemd hardened daemon   |    |  - check-config / probe /     |
 |  - Detection + Attribution   |<-->|    error-codes / IPC control  |
 |    (Faz 04-07; off hot path) |    |  - emergency-status/resume    |
 |  - ResponseController (pidfd)|    |    (daemonless, Faz 07)       |
 |  - Root-only incident journal|    +-------------------------------+
 +------------------------------+
          |  Local Unix Domain Socket (/run/koru/korud.sock)
          |  SO_PEERCRED + polkit + redacted summaries only (ADR-003)
          v
 +------------------------------+
 |  crates/koru-agent           |
 |  (unprivileged systemd --user|
 |   D-Bus notification relay)  |
 +------------------------------+
```

## Modül Sınırları ve Değişmezler
- **`koru-events`:** Bağımsız veri sözleşmesi katmanıdır; ayrıcalıklı çağrı veya platform bağımlılığı içermez. Dosya içeriği alanı tanımlanamaz (`DH-01`).
- **`koru-core`:** İş kuralları, yapılandırma, hata kodları, redakte loglama ve sabit bellekli kuyruk/harita yapılarını barındırır; `unsafe` kod içermez.
- **`koru-platform`:** Çekirdek/OS özelliklerini opsiyonel Cargo feature bayrakları (`fanotify`, `ebpf`, `btrfs`) arkasında soyutlar; eksik özelliklerde sessiz hata yerine görünür fallback döner (`SR-FAIL-04`).
- **`korud` / `koru-agent` / `koructl`:** Ayrıcalık ayrımı ikili dosya (binary) sınırında zorunlu kılınır (`ADR-003`). `korud` kullanıcının D-Bus oturumuna doğrudan bağlanmaz; tespit motoru doğrudan süreç sinyali göndermez.
- **Sıcak yol disiplini:** Ağır işler (entropi örneklemesi, yürütülebilir hash, kaynak atfı, snapshot, opsiyonel yerel LLM) sıcak yol dışında ve sınırlı kuyruklarda yürütülür (`SR-DOS-02`).
