# CyroWall Geliştirme Rehberi (`docs/DEVELOPMENT.md`)

**Faz:** 03 — Geliştirme temeli ve repo iskeleti  
**MSRV / Sabitlenen Rust sürümü:** `1.100.1` (`rust-toolchain.toml`, edition `2024`)  
**Lisans:** `MIT OR Apache-2.0` (kullanıcı alanı); Faz 08 eBPF nesneleri `Dual MIT/GPL` (`ADR-009`)

---

## 1. Rust Workspace ve Modül Sınırları

| Crate / Yol | Tür | Sorumluluk | Ayrıcalık / Güvenlik Sınırı |
|---|---|---|---|
| `crates/cyrowall-events` | `lib` | Sürümlü (`schema_version = 1`) olay ve IPC şemaları (`EventEnvelope`, `IpcFrame`), kontrol-karakteri temizliği ve redaksiyon yardımcıları | Sıfır ayrıcalıklı çağrı, sıfır `unsafe`, dosya içeriği alanı yok (`DH-01`, `DH-04`) |
| `crates/cyrowall-core` | `lib` | Sürümlü yapılandırma & migration (`0 -> 1`), hata kataloğu (`CYROWALL-E*`), JSON yapısal loglama, sabit kapasiteli sıcak-yol yapıları (`BoundedRingQueue`, `BoundedProcessMap`), sıfır-bağımlılıklı FIPS 180-4 `sha256`, canary yaşam döngüsü yöneticisi (`canary/`) ve izole test sandbox koruyucusu (`SandboxRoot`) | Varsayılan mod `ALERT_ONLY`; sıfır `unsafe`; tüm kuyruk/haritalar ve canary deposu (`< 1 MiB`) üst sınırlı (`SR-DOS-01`, `ADR-005`) |
| `crates/cyrowall-platform` | `lib` | Linux `fanotify` gözlem adaptörü (`FAN_CLASS_NOTIF`), ayrık opt-in `PermissionEventGate`, `LinuxFileIdentityProbe` (`name_to_handle_at(2)` fallback) ve opsiyonel `ebpf`/`btrfs` yetenek yoklamaları | Platform özellikleri Cargo feature bayrağı arkasında (`default = []`); `unsafe` yalnızca `fanotify/sys.rs` ile sınırlı |
| `crates/cyrowalld` | `bin` | Ayrıcalıklı sistem servisi (`--check-config`, `--probe`, `--observe-ms`, `--restarted`) | Varsayılan `ALERT_ONLY`, süreç sinyali/bloklama yok; ileride `systemd` hardening (`ADR-003`) |
| `crates/cyrowall-agent` | `bin` | Ayrıcalıksız kullanıcı oturumu ajanı iskeleti (`systemd --user`, `ADR-003`) | Yalnızca yerel Unix socket üzerinden redakte özet alır |
| `crates/cyrowallctl` | `bin` | Yerel yönetim ve acil inceleme CLI'si (`check-config`, `probe`, `error-codes`, `inspect-status`, `canary status\|init\|reconcile\|remove`, `emergency-status`) | Ağ dinleyicisi yok; `emergency-resume` Faz 07'de eklenecek |
| `fuzz/` | `cargo-fuzz` | `parse_event`, `parse_config`, `parse_ipc`, `parse_fanotify`, `parse_canary_registry` ayrıştırıcıları için libFuzzer hedefleri | Ana workspace'ten ayrı (`exclude = ["fuzz"]`), kararlı derlemeyi bozmaz |
| `tests/fixtures/` | fixture | Yalnızca sentetik TOML/JSON test girdileri | Gerçek kullanıcı dosyalarına asla dokunmaz |

---

## 2. Cargo Feature Bayrakları

| Bayrak | Varsayılan | Amaç |
|---|---|---|
| `fanotify` | Kapalı (`default = []`) | Linux `fanotify` gözlem adaptörünü derler (tam uygulama: Faz 04) |
| `ebpf` | Kapalı (`default = []`) | Opsiyonel `libbpf CO-RE` telemetri adaptörünü derler (tam uygulama: Faz 08, `ADR-002`) |
| `btrfs` | Kapalı (`default = []`) | Opsiyonel Btrfs salt-okunur snapshot adaptörünü derler (tam uygulama: Faz 09) |

Çalışma zamanında desteklenmeyen her özellik sessiz hata yerine açık `AdapterState::FallbackUnavailable` / `CYROWALL-E3002` durumunu raporlar.

---

## 3. Bağımlılık Envanteri ve Gerekçeleri (`SR-SC-01`)

Tüm çalışma zamanı ve test bağımlılıkları `Cargo.lock` ile kilitlidir ve `deny.toml` (`ADR-009`) lisans politikasına uygundur. Ağ (HTTP/TLS) ve async runtime crate'leri Faz 03'te bilinçli olarak eklenmemiştir.

| Crate | Kapsam | Lisans | Kullanım Amacı | Bakım Maliyeti |
|---|---|---|---|---|
| `serde` | runtime | `MIT OR Apache-2.0` | Sürümlü ve `deny_unknown_fields` doğrulamalı şemalar | Çok düşük (ekosistem standardı) |
| `serde_json` | runtime | `MIT OR Apache-2.0` | Olay zarfı ve `<= 4096 B` IPC JSON ayrıştırması | Çok düşük |
| `toml` | runtime | `MIT OR Apache-2.0` | `/etc/cyrowall/config.toml` ayrıştırma ve `0 -> 1` migration | Düşük |
| `thiserror` | runtime | `MIT OR Apache-2.0` | Sıfır ek maliyetli tipli hata hiyerarşisi (`CyroWallError`) | Çok düşük |
| `tracing` | runtime | `MIT` | Yapısal gözlemlenebilirlik ve redakte audit olayları | Düşük |
| `tracing-subscriber` | runtime | `MIT` | JSON/compact yapısal log çıktısı (minimum feature seti) | Düşük |
| `clap` | runtime | `MIT OR Apache-2.0` | `cyrowalld`, `cyrowall-agent` ve `cyrowallctl` CLI argüman ayrıştırıcısı | Düşük |
| `libc` | optional (`fanotify`) | `MIT OR Apache-2.0` | Yalnızca `cyrowall-platform/src/fanotify/sys.rs` içinde Linux `fanotify_init`/`fanotify_mark`/`name_to_handle_at`/`poll`/`read`/`write` ABI bağlantısı (zaten `Cargo.lock` içindeydi) | Çok düşük (resmi Rust ABI crate'i) |
| `criterion` | dev-only | `MIT OR Apache-2.0` | İstatistiksel sıcak-yol mikro-benchmark'ları (`default-features = false`) | Düşük (üretime girmez) |
| `tempfile` | dev-only | `MIT OR Apache-2.0` | Gerçek kullanıcı dosyalarına dokunmayan izole sandbox test dizinleri | Çok düşük (üretime girmez) |

---

## 4. Yapılandırma Şeması ve Migration Politikası

- Güncel şema sürümü: **`schema_version = 1`**.
- Varsayılan yapılandırma: `mode = "ALERT_ONLY"`, `protected_roots = []`, tüm opsiyonel özellikler (`ebpf_telemetry`, `btrfs_snapshots`, `local_llm_explainer`, `permission_gating`) **`false`**.
- `schema_version = 0` → `1` migration kuralı (`parse_and_migrate_config`):
  - Eksik kuyruk ve saklama alanları güvenli varsayılanlarla doldurulur.
  - Eski sürümde `mode = "SUSPEND"` varsa migration bunu güvenli biçimde **`ALERT_ONLY`** düzeyine düşürür; yükseltme hiçbir zaman otomatik yapılmaz.
  - Bilinmeyen alanlar `deny_unknown_fields` ile reddedilir; `schema_version > 1` sürümleri `CYROWALL-E1002` ile açıkça reddedilir.

---

## 5. Yerel Doğrulama, Benchmark, Soak ve Fuzz Komutları

```bash
# Biçimlendirme ve clippy (uyarılar hata sayılır)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# Birim, fixture, altın redaksiyon, fuzz-smoke ve soak testleri
cargo test --workspace --locked
cargo test --workspace --all-features --locked

# Mikro-benchmark (criterion)
cargo bench --workspace --locked

# Faz 04 & Faz 05 canlı sandbox benchmark'ları
cargo run --release --locked -p cyrowall-platform --features fanotify --example fanotify_bench
cargo run --release --locked -p cyrowall-platform --features fanotify --example canary_bench

# Sistem düzeyi sentetik benchmark & FD/RSS smoke kapısı
cargo run --release --locked -p cyrowall-core --example bench_harness -- \
  --events 50000 --max-p95-us 500 --min-eps 5000

# Tedarik zinciri ve ajan yapılandırması denetimleri
cargo deny check
cargo audit
python3 scripts/check_agent_config.py

# Opsiyonel nightly libFuzzer koşusu (nightly + cargo-fuzz kuruluysa)
# cargo +nightly fuzz run parse_event -- -max_total_time=30
```

---

## 6. Sürümleme ve Branch Yönetişimi

- **Sürümleme:** Semantic Versioning 2.0.0 (`0.MINOR.PATCH` MVP öncesi).
- **Branch koruması:** `main` dalı korumalıdır; doğrudan push yasak, tüm CI kapıları zorunludur.
- **İmzalı commit/etiket:** `git commit -S -s` (GPG/SSH imza + DCO `Signed-off-by`) ve sürüm etiketlerinde `git tag -s`.
