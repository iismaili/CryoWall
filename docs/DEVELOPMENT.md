# CyroWall Geliştirme ve Test Mimarisi Rehberi (`docs/DEVELOPMENT.md`)

**Sürüm:** `0.1.0` (Faz 14) · **Son güncelleme:** 2026-12-18  
**Sabitlenen Rust sürümü (MSRV):** `1.100.1` (`rust-toolchain.toml`, edition `2024`)  
**Lisans:** `MIT OR Apache-2.0` (kullanıcı alanı); opsiyonel `bpf/` eBPF kaynağı `Dual MIT/GPL` ([ADR-009](./adr/ADR-009-lisans-ve-ebpf-gpl-uyumu.md), [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md))

---

## 1. Rust Workspace ve Modül Sınırları

| Crate / Yol | Tür | Sorumluluk | Ayrıcalık / Güvenlik Sınırı |
|---|---|---|---|
| `crates/cyrowall-events` | `lib` | Sürümlü (`schema_version = 1`) olay, bildirim ve IPC şemaları (`EventEnvelope`, `IpcFrame`, `IpcRequest`/`IpcResponse`), kontrol-karakteri/HTML/ANSI temizliği ve redaksiyon doğrulayıcıları | `%0 unsafe`, sıfır ayrıcalıklı çağrı, dosya içeriği alanı yok (`DH-01`, `DH-04`) |
| `crates/cyrowall-core` | `lib` | Yapılandırma & `0 -> 1` migration (`config`), hata kataloğu (`CYROWALL-E*`), JSON loglama, sabit kapasiteli sıcak yol yapıları (`BoundedRingQueue`, `BoundedProcessMap`), FIPS 180-4 `sha256`, canary yöneticisi (`canary/`), O(1) davranışsal risk motoru + entropi + atıf (`detection/`), müdahale kontrolcüsü + hash zincirli WAL günlüğü (`response/`), Btrfs snapshot kataloğu & 2 aşamalı restore planı (`btrfs/`), varsayılan kapalı `0`-token/LLM açıklayıcı (`explainer/`), izole `SandboxRoot` | `%0 unsafe`; varsayılan `ALERT_ONLY`; tüm kuyruk/harita/önbellek yapıları sabit üst sınırlı (`SR-DOS-01`) |
| `crates/cyrowall-platform` | `lib` | Linux `fanotify` gözlem adaptörü (`FAN_CLASS_NOTIF`), ayrık `PermissionEventGate`, `pidfd` + fallback `LinuxProcessSignaler` (`response.rs`), opsiyonel `libbpf CO-RE` telemetri & tekilleştirme (`ebpf/`), opsiyonel Btrfs RO adaptör/işçi (`btrfs/`), Unix socket IPC + `SO_PEERCRED` + fail-closed `polkit` (`ipc.rs`), çevrimdışı/ağsız LLM alt süreç adaptörü (`llm.rs`), `sd_notify` + SELinux probu + `/proc/net` soket denetimi (`systemd.rs`) | Platform özellikleri feature bayrağı arkasında (`default = []`); audited `unsafe` yalnızca 5 dar syscall/FFI sarmalayıcı modülünde (`fanotify/sys.rs`, `response.rs`, `ipc.rs`, `ebpf/libbpf_loader.rs`, `btrfs/probe.rs`) |
| `crates/cyrowalld` | `bin` | Ayrıcalıklı sistem servisi (`--daemon`, `--check-config`, `--probe`, `--observe-ms`, `--restarted`), IPC sunucusu, başlangıç WAL mutabakatı, `sd_notify` | `%0 unsafe`; sertleştirilmiş `cyrowalld.service` (`1.9 OK :-)`, `PrivateNetwork=yes`, `AF_UNIX`) |
| `crates/cyrowall-agent` | `bin` | Ayrıcalıksız kullanıcı oturumu bildirim ajanı (`systemd --user`, freedesktop D-Bus, TR/EN, tekrar sınırlaması) | `%0 unsafe`; sıfır capability (`1.0 OK :-)`); yalnızca redakte özet alır |
| `crates/cyrowallctl` | `bin` | Yönetim, `status`/`protect`/`unprotect`/`mode`/`events`/`incident`/`resume`/`false-positive`/`allowlist`/`snapshot`/`export-report`/`health-check`/`diagnose`/`purge-data` ve daemon'sız `emergency-status`/`emergency-resume` CLI | `%0 unsafe`; ağ dinleyicisi yok |
| `bpf/` | C (opsiyonel) | Minimal salt-telemetri `libbpf CO-RE` eBPF programı (`cyrowall_telemetry.bpf.c`, 96 B `v1` ABI) | `Dual MIT/GPL`, sinyal gönderemez, kullanıcı alanına statik bağlanmaz |
| `packaging/` | Paketleme | Fedora RPM `.spec`, sertleştirilmiş `systemd` birimleri, `tmpfiles`, `polkit` XML, D-Bus koruma politikası, derlenen SELinux `.te`/`.fc` modülü, varsayılan `cyrowall.toml` | Çevrimdışı RPM + CycloneDX 1.5 SBOM + OpenPGP/SHA-256 doğrulama |
| `site/` | Statik site | Sıfır-JS, sıfır-üçüncü-taraf, sıfır-çerez statik HTML/CSS proje sitesi + `.well-known/security.txt` + `_headers` | `scripts/verify_release_and_site.py` ile otomatik güvenlik taraması |
| `fuzz/` | `cargo-fuzz` | 10 ayrıştırıcı için libFuzzer hedefleri (`exclude = ["fuzz"]`) | Kararlı workspace derlemesini bozmaz |
| `tests/fixtures/` | Fixture | Deterministik FP/FN tespit senaryoları (`16` fixture) + `4` golden redaksiyon JSON dosyası | Gerçek kullanıcı dosyalarına asla dokunmaz |

---

## 2. Cargo Feature Bayrakları

| Bayrak | Varsayılan | Amaç |
|---|---|---|
| `fanotify` | Kapalı (`default = []`) | Linux `fanotify` gözlem adaptörü ve canlı Linux benchmark/testlerini derler |
| `ebpf` | Kapalı (`default = []`) | Opsiyonel `libbpf CO-RE` telemetri adaptörü ve 96 B ABI ayrıştırıcısını derler (`ADR-002`, `ADR-012`) |
| `btrfs` | Kapalı (`default = []`) | Opsiyonel Btrfs salt-okunur snapshot adaptörü ve asenkron işçiyi derler (`ADR-006`) |

Çalışma zamanında desteklenmeyen her özellik sessiz hata yerine açık `AdapterState::FallbackUnavailable` / `CYROWALL-E3002` durumunu raporlar.

---

## 3. Bağımlılık Envanteri ve Tedarik Zinciri Politikası (`SR-SC-01`)

Tüm bağımlılıklar [Cargo.lock](../Cargo.lock) dosyasında kilitlidir (`90` üçüncü taraf crate + `6` workspace crate + `1` opsiyonel eBPF dosyası = `97` SBOM bileşeni). Tam lisans dökümü [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) dosyasındadır. Ağ (HTTP/TLS) ve async runtime crate'leri bilinçli olarak eklenmemiştir.

| Doğrudan Crate | Kapsam | Lisans | Amaç | Bakım Maliyeti |
|---|---|---|---|---|
| `serde` | runtime | `MIT OR Apache-2.0` | Sürümlü, `deny_unknown_fields` doğrulamalı şemalar | Çok düşük |
| `serde_json` | runtime | `MIT OR Apache-2.0` | Olay zarfı, WAL ve `<= 4096 B` IPC JSON ayrıştırması | Çok düşük |
| `toml` | runtime | `MIT OR Apache-2.0` | `/etc/cyrowall/cyrowall.toml` ayrıştırma ve `0 -> 1` migration | Düşük |
| `thiserror` | runtime | `MIT OR Apache-2.0` | Tipli hata kataloğu (`CyroWallError`) | Çok düşük |
| `tracing` / `tracing-subscriber` | runtime | `MIT` | Yapısal gözlemlenebilirlik ve redakte denetim olayları | Düşük |
| `clap` | runtime | `MIT OR Apache-2.0` | CLI argüman ayrıştırma | Düşük |
| `libc` | optional (`fanotify`) | `MIT OR Apache-2.0` | Linux syscall ABI sarmalayıcıları | Çok düşük |
| `criterion` / `tempfile` | dev-only | `MIT OR Apache-2.0` | Mikro-benchmark ve izole geçici test dizinleri (üretime girmez) | Çok düşük |

---

## 4. Test Mimarisi ve Güvenli Test Sınırları

CyroWall hiçbir testte gerçek fidye yazılımı kullanmaz ve `$HOME` veya ana sistem dosyalarına dokunmaz (`SandboxRoot` koruyucusu `/` ve `$HOME` yollarını kesin reddeder).

| Katman | Konum / Hedef | Kapsam |
|---|---|---|
| **Birim & deterministik sözleşme testleri** | `crates/*/tests/` | Şema migration, hata kataloğu, canary, risk motoru, atıf, WAL hash zinciri, eBPF 96 B ABI/ELF, Btrfs katalog/plan, açıklayıcı redaksiyon/token bütçesi, `systemd` probu |
| **FP/FN replay & golden redaksiyon** | `tests/fixtures/detection/` (`16` fixture), `tests/fixtures/golden/` (`4` golden JSON) | `0/8` FP `SUSPEND`, `6/6` sentetik saldırı, `0 B` dosya içeriği ve tam yol sızıntısı engeli |
| **Canlı Linux düşmanca testler** | `phase12_adversarial_linux`, `fanotify_live_linux`, `response_live_linux` | İzole `/tmp` içinde gerçek `fanotify`, `pidfd`, PID reuse, self-`SIGCONT`, `/proc` spoof & yorumlayıcı, crash/restart kurtarma |
| **E2E IPC, UX ve paketleme testleri** | `ux_ipc_e2e`, `explainer_cli_e2e`, `phase12_hardening_e2e`, `phase13_packaging_e2e` | Gerçek Unix soketi, ajan öldürme dayanımı, sıfır `AF_INET` soket, `health-check`/`diagnose`/`purge-data` |
| **Fuzzing (10 hedef)** | `fuzz/fuzz_targets/*.rs` + `fuzz_smoke_tests` | `parse_event`, `parse_config`, `parse_ipc`, `parse_fanotify`, `parse_canary_registry`, `parse_incident_journal`, `parse_ebpf_record`, `parse_proc_attribution`, `parse_replay_scenario`, `parse_snapshot_catalog` (`4.096` deterministik mutasyon + opsiyonel nightly libFuzzer) |
| **Benchmark & hızlandırılmış soak** | `crates/cyrowall-platform/examples/*_bench.rs`, `bench_harness` | `p50/p95/p99`, `VmRSS`/`VmHWM`, FD deltası, `drops`, `files-lost-before-stop` (`1 warmup + 5 koşu`) |
| **Tek kullanımlık Fedora VM betikleri (`VM-Pending`)** | `scripts/run_vm_*.sh`, `02-TEKNIK-FIZIBILITE/poc/vm/run_vm_pocs.sh` | Temiz VM `dnf` yaşam döngüsü, canlı SELinux `Enforcing` AVC, 24s soak, cgroup v2, `CAP_BPF` verifier, loopback Btrfs |
| **Paket, SBOM, imza ve statik site doğrulaması** | `scripts/build_fedora_rpm.sh`, `verify_rpm_package.py`, `generate_sbom.py`, `verify_release_and_site.py` | Çevrimdışı RPM, 18/18 dosya/izin, CycloneDX 1.5 SBOM, OpenPGP + SHA-256 tamper reddi, site CSP/HSTS/no-3p/`security.txt` + yasak iddia taraması |

---

## 5. Yerel Doğrulama Komutları

Aşağıdaki komutlar bir geliştirici tarafından başka bir dış hizmet gerektirmeden sırayla çalıştırılabilir:

```bash
# 1) Biçimlendirme ve Clippy (tüm uyarılar hata sayılır)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# 2) Birim, fixture, golden redaksiyon, canlı Linux, E2E ve fuzz-smoke testleri
cargo test --workspace --locked
cargo test --workspace --all-features --locked

# 3) Performans smoke kapısı ve ana benchmark'lar
cargo run --release --locked -p cyrowall-core --example bench_harness -- \
  --events 50000 --max-p95-us 500 --min-eps 5000
cargo run --release --locked -p cyrowall-platform --example phase13_resource_bench

# 4) Tedarik zinciri, lisans, güvenlik açığı ve ajan yapılandırması
cargo deny check
cargo audit --no-fetch
python3 scripts/check_agent_config.py

# 5) Çevrimdışı Fedora RPM, CycloneDX 1.5 SBOM ve imza/site güvenlik doğrulaması
python3 scripts/generate_sbom.py --output /tmp/cyrowall-0.1.0-sbom.cdx.json
bash scripts/build_fedora_rpm.sh /tmp/cyrowall-rpm-dist
python3 scripts/verify_rpm_package.py /tmp/cyrowall-rpm-dist/cyrowall-*.rpm
python3 scripts/verify_release_and_site.py --self-test
python3 scripts/verify_release_and_site.py --site-dir site --headers-file site/_headers --check-docs
```

---

## 6. Yapılandırma Şeması, Sürümleme ve Branch Yönetişimi

- **Şema sürümü:** `schema_version = 1` (`0 -> 1` migration legacy `SUSPEND` değerini güvenli biçimde `ALERT_ONLY`'ye düşürür; bilinmeyen alanlar `deny_unknown_fields` ile reddedilir).
- **Sürümleme:** Semantic Versioning 2.0.0 (`0.MINOR.PATCH` MVP hattı).
- **Branch koruması ve imzalı commit:** `main` korumalıdır; `git commit -S -s` (GPG/SSH imza + DCO `Signed-off-by`) ve sürüm etiketlerinde `git tag -s` kullanılır.
