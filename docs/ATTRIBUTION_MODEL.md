# CyroWall — Kanıta Dayalı Kaynak Atfı Modeli (`ATTRIBUTION_MODEL`)

**Faz:** 06 — Davranış analizi ve risk motoru  
**Durum:** Uygulandı ve sentetik testlerle doğrulandı (Faz 07 geçişi için kullanıcı onayı bekliyor)  
**İlgili kod:** `crates/cyrowall-core/src/attribution/mod.rs` · `crates/cyrowall-platform/src/attribution.rs` · `crates/cyrowall-core/tests/attribution_tests.rs`  
**İlgili karar:** [ADR-011](./adr/ADR-011-kaynak-atfi-kanit-modeli-ve-guven-duzeyleri.md) · **Gereksinimler:** `SR-ATTR-01..04`, `SR-ID-01..03`, `DH-04`

---

## 1. Amaç ve Sıcak Yol Ayrımı

Kaynak atfı modülü (`SourceAttributionEngine`) risk skorlama motorundan **ayrı bir bileşen** olarak ve **sıcak yolun dışında** çalışır (`architecture.md`, `SR-ATTR-02`):

- Sıcak yol yalnızca hafif olay-anı kimliğini (`ProcessIdentity`) sabit boyutlu `BoundedRingQueue<AttributionRequest>` (varsayılan `256`, tavan `2.048`) kuyruğuna ekler; kuyruk dolarsa açık `requests_dropped_overflow` sayacı artar.
- Ağır işlemler (boyut sınırlı yürütülebilir SHA-256, `/proc` üst süreç zinciri yürüyüşü, zaman aşımlı RPM paket sahipliği sorgusu) kuyruktan sınırlı partiler halinde çözülür.
- **Kesin adli kanıt iddiası yoktur:** Çıktı her zaman yapılandırılmış kanıt listesi (`Vec<AttributionEvidence>`) + açık güven düzeyi (`HIGH`/`MEDIUM`/`LOW`/`UNKNOWN`) taşır. Kanıt yetersiz veya çelişkiliyse CyroWall tahmin yürütmez, **`UNKNOWN`** döndürür (`README.md` §4 #16).

---

## 2. Toplanan Kanıt Alanları ve Bütçe Sınırları

| Alan | Kaynak (Linux `/proc` + platform) | Sınır / Güvenlik Kuralı |
|---|---|---|
| **Süreç kimliği** | Olay-anı `ProcessIdentity` (`pid`, `start_time_ticks`, `uid`, `gid`, `pidfd_verified`) ile canlı `/proc/<pid>/{stat,status}` çapraz kontrolü | `pid`, `start_time_ticks` veya `uid` uyuşmazsa (PID reuse) derhal `ContradictionDetected` + **`UNKNOWN`**. |
| **Yürütülebilir (`exe`) + SHA-256** | `/proc/<pid>/exe`, boyut sınırlı FIPS 180-4 SHA-256 (`max_exe_hash_bytes` varsayılan `32 MiB`, tavan `64 MiB`) | `(dev, ino, mtime_ns, size)` anahtarlı sınırlı LRU önbellek (`512`, tavan `4.096`). |
| **Sahtecilik / silinmiş ikili bayrakları** | `(deleted)` son eki, `/memfd:` öneki, `untrusted_comm` vs `exe_basename` (15-bayt `TASK_COMM_LEN` uyumlu) karşılaştırması | `comm_spoofed`, `exe_deleted`, `exe_memfd` açıkça işaretlenir; silinmiş/`memfd` ikililerde güven en fazla **`LOW`**. |
| **Üst süreç zinciri (lineage)** | `/proc/<ppid>/{stat,status,exe}` sınırlı yürüyüşü (`max_lineage_depth` varsayılan `4`, tavan `5`) | Döngü ve üst-PID reuse (`parent_start > child_start`) korumalıdır. MVP'de **yalnızca bağlamdır** (`SR-RESP-05`). |
| **Oturum / cgroup / namespace** | `/proc/<pid>/{cgroup,sessionid,status}` (`NSpid:` derinliği) | `systemd_unit` (`.service`/`.scope`) ve `Host`/`Flatpak`/`Container`/`NestedPidNamespace`/`Unresolved` sınıflandırması. |
| **Yorumlayıcı & betik bağlamı** | Bilinen yorumlayıcı (`python*`, `bash`, `sh`, `node`, `perl`, `ruby`, `php` vb.) + `/proc/<pid>/cmdline` (max `8 KiB`, `32` arg) | Ham `argv` redakte edilir (`redact_cmdline_summary`: `--token=`, `--password=`, `Bearer` maskelenir). |
| **Başlatılma ipuçları (`LaunchHint`)** | Kanıt varsa: `/tmp`, `/dev/shm`, `Downloads`/`İndirilenler` konumu (`exe`/`script`/`cwd`), tarayıcı/e-posta/terminal/dosya yöneticisi üst süreci, `systemd --user` | Kanıt yoksa boş bırakılır; tahmin yürütülmez. |
| **Enjeksiyon farkındalığı (`SR-ATTR-04`)** | `/proc/<pid>/environ` (max `32 KiB`) içinde boş olmayan `LD_PRELOAD=` taraması | Yalnızca boolean `ld_preload_detected` saklanır; ortam değişkeni değerleri (sır/token) **asla** tutulmaz. |
| **Paket sahipliği** | Sıcak yol dışında `/usr/bin/rpm -qf -- <exe>` (kabuksuz, mutlak yol, timeout varsayılan `250 ms`, tavan `1000 ms`) | Zaman aşımında süreç sonlandırılır ve `PackageOwnership::TimedOut` döner. |

---

## 3. Güven Düzeyi Karar Matrisi (`AttributionConfidence`)

| Güven Düzeyi | Koşul | Otomatik Müdahale Uygunluğu |
|---|---|---|
| **`HIGH`** | Olay-anı `pidfd_verified = true` + eşleşen `start_time_ticks`/`uid` + disk üzerinde sağlam `exe` + `Host` namespace + oturum/cgroup bağlamı + `LD_PRELOAD` yok + (yorumlayıcıysa tam üst zincir) | Politika ve kritik riskle uyumlu |
| **`MEDIUM`** | Doğrulanmış `start_time_ticks`/`uid` + sağlam `exe`, ancak ikincil bağlam kısmi (`pidfd` yok, `Flatpak`/`Container`/`NestedPidNamespace`, `LD_PRELOAD` var veya üst zincir eksik) | `Host`/desteklenen sınırda politikaya tabi |
| **`LOW`** | Silinmiş binary (`(deleted)`), `memfd_create` yürütmesi veya `/proc/<pid>/exe` çözümlenemedi | **Kesinlikle yasak** (`ALERT_ONLY`, `README.md` §4 #3) |
| **`UNKNOWN`** | Eksik `start_time_ticks`, süreç çıkmış/okunamıyor, **PID reuse (`start_time_ticks` uyuşmazlığı)**, UID çelişkisi veya `Unresolved` namespace | **Kesinlikle yasak** (`ALERT_ONLY`); CyroWall tahmin yürütmez |

---

## 4. Katmanlı Redaksiyon (`DH-04`)

- **Root-only incident kaydı (`SourceAttribution`):** Adli inceleme ve güvenli `Resume` için tam `exe_path_root_only`, `cwd_root_only`, yorumlayıcı `script_path_root_only` ve üst süreç yollarını tutar (sır/token maskeli cmdline özetiyle).
- **Kullanıcı oturumu / log / IPC özeti (`RedactedAttributionSummary`):** Yalnızca `exe_basename`, 16-karakter `exe_sha256_prefix`, `script_basename`, üst süreç taban adları, `systemd_unit`, `namespace_isolation`, `launch_hints`, `ld_preload_detected`, `package_owner` ve `confidence` taşır. Ev dizini yolları, `cwd` ve ham komut satırı argümanları tamamen çıkarılır (altın redaksiyon testi: `extracts_interpreter_script_launch_hints_and_redacts_secrets_and_paths`).
