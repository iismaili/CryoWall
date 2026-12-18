# CyroWall — Test ve Doğrulama Matrisi (`docs/TEST_MATRIX.md`)

**Tarih:** 2026-12-18 (Faz 12 – Faz 14)  
**Ortam (Çalıştırılan):** Fedora Linux 45 sandbox (`7.3.8-300.fc45.x86_64`), `uid=1000` (ayrıcalıksız), yalnızca izole `SandboxRoot` (`/tmp/*`) ve sentetik veri. **Ana makine verisine dokunulmamıştır.**  
**Durum etiketleri:** `PASS (Sandbox)` · `PASS (Deterministic)` · `VM-Pending` (tek kullanımlık ayrıcalıklı Fedora VM gerektirir) · `UX-Pending` (insan kullanıcı testi gerektirir) · `Faz 14` (henüz dağıtılmamış çıktı).

---

## 1. Yanlış Pozitif (False Positive) Matrisi (`tests/fixtures/detection/`)

Hedef (`docs/SUCCESS_METRICS.md`): Standart masaüstü iş yüklerinde **`0` otomatik `SUSPEND`**; tüm senaryolar deterministik (`run1 == run2`).

| # | İş Yükü / Fixture | Beklenen Aralık | Ölçülen Tepe Seviye & Skor | `action_eligible` (`SUSPEND`) | Durum |
|---|---|---|---|---|---|
| 1 | Yedekleme (`fp_backup_restic_borg`) — restic/borg salt-okunur tarama + canary read | `LOW..=LOW` | `Low (5)` | `false` | `PASS (Deterministic)` |
| 2 | Git & IDE toplu yazma (`fp_ide_git_bulk_rewrite`) | `LOW..=HIGH` | `Medium (48)` | `false` | `PASS (Deterministic)` |
| 3 | Paket yöneticisi (`fp_pkg_manager_dnf`) | `LOW..=MEDIUM` | `Low (15)` | `false` | `PASS (Deterministic)` |
| 4 | Medya dönüştürme (`fp_media_ffmpeg_transcode`) | `LOW..=MEDIUM` | `Low (10)` | `false` | `PASS (Deterministic)` |
| 5 | Arşivleme (`fp_archive_tar_zstd`) | `LOW..=MEDIUM` | `Low (10)` | `false` | `PASS (Deterministic)` |
| 6 | Veritabanı (`fp_database_sqlite_wal`) — SQLite WAL/checkpoint sayfa yazımları | `LOW..=MEDIUM` | `Low (20)` | `false` | `PASS (Deterministic)` |
| 7 | Meşru şifreleme (`fp_legit_encryption_gpg_age`) | `LOW..=MEDIUM` | `Low (12)` | `false` | `PASS (Deterministic)` |
| 8 | Tek dosya yüksek entropi (`fp_entropy_only_single_file`) | `LOW..=LOW` | `Low (28)` | `false` | `PASS (Deterministic)` |

- **Özet FP Oranı (sentetik matris):** Otomatik `SUSPEND` FP = **`0/8 (%0,0)`**, `HIGH`/`CRITICAL` alarm FP = **`0/8 (%0,0)`**. *(Canlı masaüstü iş yükü gözlemi `VM-Pending`.)*

---

## 2. Yanlış Negatif (False Negative) Sentetik Saldırı Matrisi

> Gerçek fidye yazılımı kullanılmaz; yalnızca izole sentetik olay/dosya desenleri test edilir.

| # | Sentetik Saldırı Deseni / Fixture | Ölçülen Tepe Seviye & Skor | `action_eligible` (`SUSPEND`) | `ALERT_ONLY` Modda `action_eligible` | Durum |
|---|---|---|---|---|---|
| 1 | Canary tetiklemeli hızlı patlama (`fn_canary_triggered_burst`) | `Critical (128)` *(<= 5 dosya / adım <= 9)* | `true` | `false` | `PASS (Deterministic)` |
| 2 | Canary'den kaçınan hızlı patlama (`fn_canary_avoiding_fast_burst`) | `Critical (148)` | `true` | `false` | `PASS (Deterministic)` |
| 3 | Yavaş hızda saldırı (`fn_slow_rate_attack`) | `Critical (138)` | `true` | `false` | `PASS (Deterministic)` |
| 4 | Paralel süreç havuzu / cgroup (`fn_parallel_worker_pool_cgroup`) | `Critical (113)` *(yalnızca tek doğrulanmış süreç hedef alınır)* | `true` | `false` | `PASS (Deterministic)` |
| 5 | Uzantı değiştirmeden üzerine yazma (`fn_extension_preserving_overwrite`) | `Critical (101)` | `true` | `false` | `PASS (Deterministic)` |
| 6 | Kısmi başlık (4 KiB) şifreleme benzeri desen (`fn_partial_header_encryption`) | `Critical (91)` | `true` | `false` | `PASS (Deterministic)` |
| + | Güvenlik kapıları: `safety_allowlist_anomaly_audit` & `safety_overflow_degraded` | `High (60)` / `Critical (143)` | `false` / `false` | `false` | `PASS (Deterministic)` |

- **Özet Sentetik Tespit Oranı:** **`6/6 (%100,0)`** tespit, **`0/6`** kaçırma; `ALERT_ONLY` modda **`0/6`** müdahale.
- **Bilinen FN Sınırı:** 30 sn pencerede çok düşük hızda (trickle) ve canary'lerden kaçınan saldırılar hız eşiğinin altında kalabilir (`docs/USER_GUIDE.md` §10).

---

## 3. Kaynak Atfı Doğruluk Matrisi (`source-attribution-accuracy`)

Testler: `phase12_hardening_tests::source_attribution_accuracy_matrix_has_zero_false_attributions`, `phase12_adversarial_linux::live_proc_attribution_catches_spoofed_comm_and_interpreter_script`, `attribution_tests` (`6` test).

| # | Senaryo | Beklenen Sonuç | Gözlenen Sonuç | Yanlış Atıf? | Durum |
|---|---|---|---|---|---|
| 1 | Doğrulanmış normal host ikilisi (`/usr/bin/valid_app`) | `High` + doğru `exe_basename` + SHA-256 | `High`, `exe_basename=valid_app` | Hayır | `PASS` |
| 2 | Sahte süreç adı (`comm="systemd"` via `prctl(PR_SET_NAME)`, gerçek ikili `/tmp/spoof_sim` & canlı Python) | `comm_spoofed=true`, gerçek `exe` bildirilir | `comm_spoofed=true`, gerçek ikili bildirildi (hem birim hem canlı `/proc`) | Hayır | `PASS (Sandbox + Live Linux)` |
| 3 | Silinmiş yürütülebilir (`(deleted)`) | `exe_deleted=true`, güven `Low`/`Unknown` | `exe_deleted=true`, `Low` | Hayır | `PASS` |
| 4 | Dosyasız `memfd:` yürütülebilir | `exe_memfd=true`, güven `Low`/`Unknown` | `exe_memfd=true`, `Low` | Hayır | `PASS` |
| 5 | Yorumlayıcı betiği (`python3 script.py --api-token=...`) | Yorumlayıcı ayrımı; redakte görünümde dizin/gizli yok | `interpreter=Some`, gizli parametre & tam yol redakte edildi (hem birim hem canlı `/proc`) | Hayır | `PASS (Sandbox + Live Linux)` |
| 6 | Container / Flatpak ad alanı (`NSpid` derinlik > 1) | `NamespaceIsolation::Flatpak`, asla `Host` değil | `Flatpak` olarak korundu | Hayır | `PASS` |
| 7 | PID yeniden kullanımı (`start_time` uyuşmazlığı, masum `/usr/bin/kate`) | `Unknown`, `exe_path=None` (asla masum ikiliye atıf yapılmaz) | `Unknown`, `exe_path=None` | Hayır | `PASS` |
| 8 | Hızla sonlanan / `/proc`'ta kaybolan süreç | `Unknown`, tahmin yok | `Unknown`, `exe_path=None` | Hayır | `PASS` |

- **Kaynak Atfı Doğruluğu:** **`8/8 (%100,0)`** · **Yanlış Atıf Oranı (`false_attribution_rate`):** **`0/8 (%0,0)`**.

---

## 4. Hata Enjeksiyonu, Yarış Koşulları, Kurtarma ve Aynı-UID Saldırgan Testleri

| Test Alanı | Doğrulayan Test / Komut | Gözlenen Sonuç | Durum |
|---|---|---|---|
| **Fuzzing (event, config, IPC JSON & length-prefixed, journal, canary, snapshot, eBPF, fanotify)** | `fuzz_smoke_tests` (4.096 mutasyon + adversarial korpus), `fanotify_unit_and_failsafe::fanotify_binary_parser_fuzz_smoke_never_panics`, `fuzz/fuzz_targets/*.rs` (10 hedef) | 0 panik, 0 sınırsız tahsis *(nightly `cargo-fuzz` libFuzzer uzun koşusu `VM-Pending`)* | `PASS (Sandbox)` |
| **Event flood & kuyruk taşması & BPF ringbuf kaybı** | `fanotify_live_linux::live_userspace_and_kernel_overflow_are_visible_and_never_silent`, `phase12_hardening_tests::event_flood_and_bpf_ringbuf_loss_are_visible_and_block_auto_action` | Gizli drop = 0; `QueueOverflow` işaretçisi + `telemetry_degraded=true` + `action_eligible=false` | `PASS (Sandbox)` |
| **Permission-gating timeout & circuit breaker & daemon erişilemez durum** | `fanotify_unit_and_failsafe::permission_gate_enforces_deadline_concurrency_and_circuit_breaker`, `failsafe_matrix_projects_valid_ipc_status_for_overflow_privilege_and_restart`, `ux_ipc_e2e` | Timeout'ta fail-open (`Allow`) ile kilitlenme yok, circuit breaker görünür degraded durum üretir; daemon yokken CLI koruma olmadığını ve `emergency-status` yolunu gösterir | `PASS (Sandbox)` |
| **Disk-full / WAL yazım hatası** | `phase12_hardening_tests::disk_full_journal_write_failure_strictly_aborts_sigstop`, `btrfs_adapter_tests` | WAL yazılamazsa `SIGSTOP` kesinlikle iptal (`JournalFailureAborted`, 0 sinyal), bastırılamaz `JournalDegraded` alarmı | `PASS (Sandbox)` |
| **PID reuse, process exit race, stale pidfd** | `phase12_adversarial_linux::live_pid_reuse_process_exit_race_and_stale_pidfd_never_signal_wrong_process` | Yanlış `start_time` → `IdentityMismatch` (masum çocuk durdurulmaz); çıkmış süreç → `ProcessExited` | `PASS (Live Linux)` |
| **`emergency-resume` kapsamı & bozuk/eksik WAL güvenliği** | `phase12_hardening_tests::emergency_resume_only_resumes_cyrowall_owned_and_stops_safely_on_corrupt_or_missing_state`, `phase12_adversarial_linux::live_external_stopped_process_is_not_resumed_by_emergency_resume` | Dışarıdan durdurulmuş süreç devam ettirilmez; eksik/kurcalanmış WAL'da 0 sinyal ile güvenli duruş | `PASS (Live Linux)` |
| **Daemon crash/restart, yarım upgrade, UI/IPC kesintisi** | `phase12_adversarial_linux::live_same_uid_attacker_sigcont_evasion_and_daemon_crash_restart_recovery`, `canary_lifecycle_tests`, `phase12_hardening_e2e` | Crash sonrası `reconcile_on_startup` askıdaki süreci 0 otomatik resume ile listeler; daemon'sız `emergency-resume` kurtarır; `mode off` `permission_gating`'i temizler; bozuk WAL `GetStatus`'ta `Degraded` görünür | `PASS (Live Linux + E2E)` |
| **Aynı-UID saldırgan (`SIGCONT`, ajan öldürme, config/IPC yazımı)** | `phase12_adversarial_linux::live_same_uid_attacker_sigcont_evasion_and_daemon_crash_restart_recovery`, `phase12_hardening_e2e::same_uid_kills_user_agent_while_daemon_ipc_and_ux_flow_continue_unimpaired`, `sec_p12_hardening_rejects_world_writable_config_and_rolls_back_on_write_error` | Self-`SIGCONT` yakalanıp yeniden durduruldu + bastırılamaz alarm; ajan `SIGKILL` edilince daemon IPC & WAL sağlam kaldı; world-writable config & yetkisiz `polkit` IPC reddedilip WAL'a denetim kaydı işlendi | `PASS (Live Linux + E2E)` |
| **Güncelleme/rollback & bozuk config** | `phase12_hardening_tests::config_upgrade_migration_and_corrupt_rejection`, `phase12_hardening_e2e::sec_p12_hardening_rejects_world_writable_config_and_rolls_back_on_write_error` | v0→v1 legacy `SUSPEND`→`ALERT_ONLY` düşüşü, gelecek şema/bozuk TOML/bilinmeyen alan reddi, salt-okunur dizinde bellek içi rollback doğrulandı | `PASS (Sandbox + E2E)` |
| **Log/incident golden redaksiyon testleri** | `fixture_and_redaction_tests::phase12_golden_snapshot_files_match_all_redacted_surfaces_and_isolate_root_paths` (`tests/fixtures/golden/*.golden.json`) | 4 golden JSON birebir eşleşti; redakte yüzeylerde `/home/alice`, dosya adı, ANSI, HTML markup, gizli parametre yok; tam yol yalnızca root-only WAL'da | `PASS (Deterministic)` |
| **UX 4 ana akış (alarmı anlama, FP çözme, resume, kapatma)** | `ux_ipc_e2e`, `explainer_cli_e2e`, `phase12_hardening_e2e` | TR/EN bildirim & `incident explain`, `false-positive` + `allowlist`, onaylı `resume`, `mode off` + açık olay uyarısı E2E doğrulandı *(gerçek kullanıcı gözlemi `UX-Pending`)* | `PASS (Automated E2E)` / `UX-Pending` |
| **İmza/checksum & statik site güvenlik taraması** | `python3 scripts/verify_release_and_site.py --self-test` & `--site-dir site --headers-file site/_headers --check-docs` | SHA-256 + geçici OpenPGP imzalama/doğrulama + 1 bayt kurcalama reddi + `site/` HTML/CSS, `_headers` (HSTS/CSP/no-3p/no-cookie), RFC 9116 `.well-known/security.txt`, uyum belgeleri ve yasak iddia taraması geçti *(canlı barındırma sonrası dış TLS/DNS taraması `Deploy-Pending`)* | `PASS (Sandbox)` / `Deploy-Pending` |
| **Çevrimdışı Fedora RPM, SELinux `.pp` & CycloneDX 1.5 SBOM (Faz 13–14)** | `bash scripts/build_fedora_rpm.sh` + `python3 scripts/verify_rpm_package.py` + `scripts/generate_sbom.py` | 18/18 yol+izin, `systemd-analyze` (`1.9` / `1.0 OK :-)`), derlenmiş `cyrowall.pp`, `97` bileşenli deterministik SBOM, sıfır `AF_INET` soket E2E geçti *(temiz VM `dnf`/canlı `Enforcing` AVC `VM-Pending`)* | `PASS (Sandbox)` / `VM-Pending` |
| **Soak (hızlandırılmış vs 24 saat) & kaynak sınırları** | `phase12_hardening_bench` (250k olay / 5 dönem), `scripts/run_vm_soak_24h.sh` | Hızlandırılmış 250k-olay soak'ta `0 KiB` RSS artışı (`17.3 MiB` sabit), `0` FD sızıntısı (`6->6`), regresyon yok *(24 saat sürekli Fedora VM koşusu ve `systemd-run` cgroup v2 `CPUQuota=25%` koşusu `VM-Pending`)* | `PASS (Sandbox Soak)` / `VM-Pending` |
| **SELinux `Enforcing` & canlı VM çekirdek matrisi** | `scripts/run_vm_soak_24h.sh`, `scripts/run_vm_ebpf_matrix.sh`, `scripts/run_vm_btrfs_tests.sh`, `02-TEKNIK-FIZIBILITE/poc/vm/run_vm_pocs.sh` | Kodda SELinux kapatma yok; canlı Fedora `Enforcing` AVC, `CAP_SYS_ADMIN` `FAN_OPEN_PERM`, `CAP_BPF` verifier ve loopback Btrfs testi tek kullanımlık VM'de yürütülecek | `VM-Pending` |
