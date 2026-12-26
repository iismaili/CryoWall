# CyroWall TestLab — Faz 0 Keşif Raporu

## 1. Repo Durumu
- Klon dizini: `<workspace>/CryoWall` (boş klasöre klonlandı; kaynak: `https://github.com/iismaili/CryoWall.git`).
- Branch: `main` · HEAD: `ca6b262efc663afffa5a34b4e75fb78bb160cc52` · İlk durum: temiz (`clean`).

## 2. Dokümantasyon, Ajan Dosyaları, Test Altyapısı ve CI
- **README & Workspace:** `README.md`, `Cargo.toml` (edition 2024, 6 crate: `cyrowall-events`, `cyrowall-core`, `cyrowall-platform`, `cyrowalld`, `cyrowall-agent`, `cyrowallctl`; `exclude = ["fuzz"]`), `rust-toolchain.toml` (`1.100.1`).
- **AGENTS / GEMINI / `.agents`:** Repoda mevcut değil.
- **Test altyapısı:**
  - Rust unit/entegrasyon: `crates/cyrowall-core/tests/*.rs`, `crates/cyrowall-platform/tests/*.rs`, `crates/cyrowallctl/tests/*.rs`.
  - Deterministik tespit/redaksiyon fixture'ları: `tests/fixtures/detection/*.json`, `tests/fixtures/golden/*.json`.
  - Fuzz & Bench: `fuzz/fuzz_targets/parse_*.rs`, `crates/cyrowall-core/benches/hot_path.rs`, `crates/cyrowall-{core,platform}/examples/*_bench.rs`.
  - GUI testleri: `ui/tests/test_*.py` (`unittest`, headless Qt `QT_QPA_PLATFORM=offscreen`).
  - VM betikleri: `scripts/run_vm_{btrfs_tests,ebpf_matrix,packaging_tests,soak_24h}.sh`.
- **CI (`.github/workflows/ci.yml`):** 4 iş (`secret-scan-and-fuzz-presence`, `fedora-build-lint-test`, `supply-chain-audit`, `fuzz-smoke`).
  - **Uyarı:** `ci.yml` (L77–L86, L113) hâlâ eski paket adlarını (`-p koru-core`, `-p korud`, `-p koructl`, `-p koru-agent`) kullanıyor; `Cargo.toml`'daki güncel adlar `cyrowall-*`.

## 3. CLI, Daemon, API/IPC ve Event/Log Formatı
- **CLI (`crates/cyrowallctl/src/main.rs`):** `status`, `protect`, `unprotect`, `mode`, `events`, `resume`, `false-positive`, `allowlist {list,propose,add,remove}`, `export-report`, `check-config`, `probe`, `error-codes`, `inspect-status`, `canary {status,init,reconcile,remove}`, `incident {list,show,resume,review,explain}`, `snapshot {status,list,correlate,inspect,restore-plan}`, `disable-protection`, `emergency-status`, `emergency-resume`, `health-check`, `diagnose`, `purge-data`. İzole testler için `--allow-unprivileged-sandbox` ve özel `--socket`/`--config`/`--journal` bayrakları bulunur.
- **Daemon (`crates/cyrowalld/src/main.rs`, `packaging/systemd/cyrowalld.service`):**
  - Bayraklar: `--config`, `--check-config`, `--probe`, `--observe-ms <N>` (üst sınır `60_000 ms`, `--features fanotify`), `--socket`, `--serve-ms <N>`, `--daemon`, `--allow-unprivileged-sandbox`, `--polkit-mode {live,allow,deny,unavailable}`, `--restarted`.
  - Systemd: `ExecStart=/usr/libexec/cyrowalld --daemon --config /etc/cyrowall/cyrowall.toml` (`Type=notify`, `PrivateNetwork=yes`, `AF_UNIX`).
  - **Kritik bulgu (`crates/cyrowalld/src/main.rs:536-700`):** `--daemon`/`--serve-ms` yalnız `run_ipc_serve` (IPC + journal + heartbeat) çalıştırır; canlı `fanotify` + tespit + müdahale döngüsü yalnız `--observe-ms` içindeki `run_bounded_observe` yolundadır (tek süreçte birleşik çalışma akışı mevcut değil).
- **Session Agent (`crates/cyrowall-agent/src/main.rs`):** Yetkisiz D-Bus rölesi (`--status`, `--once`, `--run-ms`, `--dry-run`, `--allow-unprivileged-sandbox`).
- **IPC (`crates/cyrowall-events/src/ipc.rs`, `crates/cyrowall-platform/src/ipc.rs`, `crates/cyrowalld/src/ipc_handler.rs`):**
  - Yerel `AF_UNIX` (`/run/cyrowall/cyrowalld.sock`), 4-byte big-endian uzunluk ön ekli JSON (`schema_version = 1`, max `4096 B`, `deny_unknown_fields`).
  - İstekler: `GetStatus`, `ListRedactedIncidents`, `GetRedactedIncident`, `RequestModeChange`, `RequestResume`, `ProtectRoot`, `UnprotectRoot`, `ReportFalsePositive`, `PollNotifications`, `RegisterAgent`.
  - Güvenlik: `SO_PEERCRED` + UID izolasyonu + mutasyonlarda fail-closed `polkit` (`pkcheck`), hız sınırı `60 req / 10 s / UID`.
- **Event / Log / Journal Formatı:**
  - Event (`crates/cyrowall-events/src/event.rs`): `EventEnvelope` (`schema_version = 1`, `sequence_id`, `FileEvent`, max `8192 B`; dosya içeriği yok).
  - Log (`crates/cyrowall-core/src/logging.rs`): Varsayılan `tracing` JSON; `RedactedAuditRecord` (tam path ve `cmdline` yok, kök etiketi `<root:Label>`).
  - Journal (`crates/cyrowall-core/src/response/journal.rs`): `/var/lib/cyrowall/incidents/journal.jsonl`, `0700`/`0600`, SHA-256 hash-zincirli WAL JSONL (`SuspendIntent` + `fsync` -> `SIGSTOP` -> `SuspendOutcome`).

## 4. İzlenen Dizinler ve Sandbox Kapsam Yönetimi
- **Tanım (`crates/cyrowall-core/src/config.rs`, `packaging/config/cyrowall.toml`):** `[[protected_roots]]` (`label`, mutlak `path`, `owner_uid`, opsiyonel göreli `canary_subdir`; max 32; varsayılan boş). `/` ve sistem kökleri (`/proc`, `/sys`, `/dev`, `/run`, `/boot`, `/etc`, `/usr`, `/var`) ile symlink kökler reddedilir (`crates/cyrowall-platform/src/fanotify/path_guard.rs`). Dahili hariç tutmalar: `/var/lib/cyrowall`, `/var/log/cyrowall`, `/run/cyrowall` + kullanıcı `excluded_paths` (max 64).
- **Sandbox'ı izlemeye alma ve geri alma:**
  - Üretim ayarlarına dokunmadan geçici sandbox TOML + izole `response.incident_dir` / `canary.metadata_dir` / `--socket` kullanılır.
  - Ekleme: `cyrowallctl protect <sandbox_dir> --label Sandbox --config <sandbox_toml> --confirm --allow-unprivileged-sandbox` (veya `--socket <sandbox_sock>`).
  - Geri alma: `cyrowallctl unprotect Sandbox --config <sandbox_toml> --confirm --allow-unprivileged-sandbox` (`crates/cyrowallctl/src/ux_commands.rs`, `crates/cyrowalld/src/ipc_handler.rs:845-1035`). Son kök kaldırılırsa `SUSPEND` otomatik `ALERT_ONLY`'ye düşer.
  - Canlı `fanotify` mark hot-reload (`protect`/`unprotect` sonrası çalışan gözlemciye anlık mark ekleme/kaldırma): **bilinmiyor** (mevcut kodda `LinuxFanotifyObserver::new` başlangıçta kurar; `watch_subdirectory` yalnız alt dizin ekler, `crates/cyrowall-platform/src/fanotify/adapter.rs:84-240`).
  - Mevcut sandbox yardımcısı: `crates/cyrowall-core/src/sandbox.rs` (`SandboxRoot`: canonical path, traversal ve symlink engelleyici).

## 5. Tespit Kuralları
- **Eşikler (`crates/cyrowall-core/src/detection/config.rs:76-94`):** `medium = 30`, `high = 60`, `critical = 90`.
- **Zaman penceresi (`crates/cyrowall-core/src/config.rs:193`, `crates/cyrowall-core/src/detection/window.rs`):** Monotonik saat (`monotonic_ns`), varsayılan `window_secs = 30` (1..3600), 32 sabit halka kova (`WINDOW_BUCKETS = 32`), süreç başı 64 dosya / 32 dizin / 8 son rename; max 2048 süreç, 512 grup.
- **Puanlama ve kapılar (`crates/cyrowall-core/src/detection/mod.rs:420-825`):**
  - Ağırlıklar: `canary_write_base = 55` (+10 `>=2`), `canary_read_only = 5` (cap `<=15`), `write_burst_max = 30` (`>=8/20/40`), `distinct_files_max = 30` (`>=4/12/25`), `distinct_dirs_max = 24` (`>=2/4/8`), `rename_delete_max = 25` (`>=4` ve `%35` / `>=12` ve `%50`), `extension_change_max = 22` (`>=3/10`), `suspicious_entropy_max = 25`, `magic_destroyed_bonus = 10`, `group_correlation_max = 35`.
  - Tek başına entropi `entropy_only_score_cap = 35` ile sınırlıdır. `action_eligible = true` için `SUSPEND` + `Critical` + `!telemetry_degraded` + `!verified_allowlisted` + `!entropy_only` + `distinct_signal_families >= 2` + doğrulanmış kimlik şarttır.
- **Entropi hesabı (`crates/cyrowall-core/src/detection/entropy.rs`):** Off-hot-path Shannon entropisi (`0..=8000` mbit/byte), dosya başı max `4096 B` (büyük dosyada baş + son yarı, buffer sıfırlanır), pencere bütçesi `64` örnek / `256 KiB`, eşikler `7500` mbit ve `+1800` delta. Magic-byte (ZIP/ZSTD/XZ/PNG/PDF/MP4/PGP/Age vb.) doğal yüksek entropiyi 0 puan sayar.
  - **Önemli not (`crates/cyrowalld/src/main.rs:281`):** `run_bounded_observe` şu an `detection_engine.evaluate(&envelope.event, None, ...)` çağırır; canlı gözlem döngüsüne `EntropySampler` henüz bağlı değildir.
- **`create`/`modify`/`rename` ayrımı (`crates/cyrowall-platform/src/fanotify/parser.rs:51-61, 130-165`, `crates/cyrowall-core/src/detection/window.rs:413-481`):** `FAN_CREATE`→`Create`, `FAN_MODIFY`→`Modify`, `FAN_CLOSE_WRITE`→`CloseWrite`, `FAN_MOVED_FROM`→`MovedFrom`, `FAN_MOVED_TO`→`MovedTo`, `FAN_DELETE`→`Delete`. `MovedFrom`→`MovedTo` (2 s içinde aynı dizinde uzantı değişimi) ve çift uzantı (`.tar.gz`/`.bak`/`.tmp` hariç) `ext_change_ops` artırır.
- **Whitelist / Allowlist (`crates/cyrowall-core/src/detection/config.rs:36-65, 200-235`, `crates/cyrowall-core/src/response/protected.rs`, `crates/cyrowall-core/src/response/config.rs:40-49`):**
  - `detection.process_policies` (`ScaleWeight` / `VerifiedAllowlist`), `response.allowlist` (`AllowlistEntry`) ve değişmez sistem/masaüstü korumaları (`PID <= 1`, kernel thread, CyroWall ikilileri, güvenilir sistem dizinlerindeki `systemd`/`dbus`/`polkitd`/`plasmashell`/`gnome-shell` vb.).
  - Yalnız `comm` ile eşleşme yasak; mutlak `exe_path` (+ opsiyonel `exe_sha256`) gerekir; yorumlayıcılar (`sh`, `bash`, `python3`, `node`, `java` vb.) allowlist'e alınamaz (`SR-ATTR-03`). Allowlist'li binary canary'ye dokunur veya Critical anomali üretirse `ALERT_ONLY` denetim kaydı düşer (`SR-ATTR-04`).

## 6. Olay -> Process Eşlemesi ve Müdahale Hedefi
- **Eşleme:**
  - Hot-path (`crates/cyrowall-platform/src/fanotify/{adapter,process_cache}.rs`): `FAN_REPORT_PIDFD` (tercihli) + `meta.pid` -> 2 s TTL'li cache + `/proc/<pid>/{stat,status,cgroup}` (`starttime`, `uid/gid`, `NSpid`, Flatpak/Container/NestedPidNamespace).
  - Off-hot-path (`crates/cyrowall-core/src/attribution/mod.rs`, `crates/cyrowall-platform/src/attribution.rs`): `/proc/<pid>/exe`, boyut-sınırlı SHA-256 (`<= 32 MiB`), `cmdline`/`environ` (`LD_PRELOAD`), ebeveyn soy ağacı (derinlik 4), zaman aşımı sınırlı `rpm -qf`. Çelişki veya PID reuse durumunda `Unknown`.
  - Opsiyonel eBPF (`crates/cyrowall-platform/src/ebpf/`): Yalnız telemetri + `GroupContext` zenginleştirmesi; sinyal göndermez.
- **Müdahale hedefi (`crates/cyrowall-core/src/response/{controller,config}.rs`, `crates/cyrowall-platform/src/response.rs`):**
  - **Yalnız tek doğrulanmış PID** (`pid`, `start_time_ticks`, `uid`, `exe`).
  - **Process tree / cgroup durdurma MVP'de yasaktır** (`allow_process_tree_suspend = true` ve `terminate_enabled = true` config doğrulamasında reddedilir). Cgroup/session/parent yalnız korelasyon ve uyarı içindir.
  - Sinyal: Yalnız geri alınabilir `SIGSTOP`/`SIGCONT` (`pidfd_open` -> `/proc` doğrulama -> `pidfd_send_signal`; `ENOSYS` fallback: çift doğrulamalı `kill(2)`). `SIGKILL` yoktur. Self-`SIGCONT` kaçışında `poll_suspended_evasion` max 2 re-`SIGSTOP` dener.

## 7. Canary, Test API'si, Kurtarma/Snapshot ve GUI
- **Canary (`crates/cyrowall-core/src/canary/{mod,registry,templates}.rs`, `crates/cyrowall-platform/src/canary_probe.rs`):**
  - Kurulum tohumu (256-bit) tabanlı öngörülemez `Early`/`Late` `.txt`/`.pdf`/`.csv` tuzak dosyaları (varsayılan 2/kök, max 32, `2048 B`, PII-siz).
  - Kimlik: `(device_id, inode)` + `name_to_handle_at` handle + SHA-256. Kendi işlemini `(pid, start_time_ticks)` + 2 s lease ile bastırır; okuma varsayılan kapalı (`alert_on_read = false`).
  - **Test API'leri:** `CanaryManager::open_with_probe(..., explicit_seed: Option<[u8; 32]>)`, `StdFileIdentityProbe`, `ensure_initialized`, `reconcile_on_startup`, `evaluate_event`, `remove_all`/`remove_for_root`; CLI `cyrowallctl canary {status,init,reconcile,remove}`; tespit tekrar oynatma API'si `ReplayScenario::from_json_bytes` / `run()` (`crates/cyrowall-core/src/detection/mod.rs:952-1022`).
- **Kurtarma & Snapshot:**
  - Süreç kurtarma: Daemon-bağımsız `cyrowallctl emergency-status` ve `emergency-resume <ID> --confirm`. `mode=OFF` veya restart otomatik `SIGCONT` göndermez.
  - Btrfs snapshot (`crates/cyrowall-core/src/snapshot/`, `crates/cyrowall-platform/src/btrfs/`): Varsayılan kapalı (`btrfs_snapshots = false`), salt-okunur yerel yardımcı (`MVP_AUTO_RESTORE_DISABLED = true`), `cyrowallctl snapshot {status,list,correlate,inspect,restore-plan}` iki adımlı manuel plan üretir.
- **GUI (`ui/cyrowall_ui/app.py`, `packaging/rpm/cyrowall.spec`):** Var — opsiyonel, yetkisiz (`euid != 0`) PySide6 (Qt 6) ince istemci (`cyrowall-ui`), yalnız yerel IPC v1 kullanır (`--allow-unprivileged-sandbox`, `--dev-demo` destekli; shell/sinyal çağrısı yok).

## 8. Simülatör İçin Test-Only Dizin Önerisi
- `packaging/rpm/cyrowall.spec` ve `scripts/build_fedora_rpm.sh` yalnızca `cyrowalld`, `cyrowallctl`, `cyrowall-agent`, `packaging/`, `ui/`, `bpf/`, seçili `docs/` ve `scripts/generate_sbom.py` dosyalarını üretim paketine alır.
- **Önerilen konum:** Repo kökünde üretim workspace'inden tamamen bağımsız **`testlab/`** dizini (veya dış harness olarak `<workspace>/testlab/`; rapor/dokümanlar için `docs/testlab/`). Kök `Cargo.toml` `members` listesine eklenmez; RPM paketine (`cyrowall` ve `cyrowall-ui`) ve üretim ikililerine kesinlikle girmez.
