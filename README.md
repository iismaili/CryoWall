# CryoWall

**CryoWall** *(geliştirme kod adı: KORU)*, Fedora Workstation (ilk hedef: KDE Plasma) üzerinde çalışan, yerel, açık kaynaklı ve davranış tabanlı bir fidye yazılımı erken müdahale kalkanıdır.

> [!NOTE]
> Proje erken geliştirme (`0.1.0`, MVP öncesi) aşamasındadır. Varsayılan çalışma modu her zaman **`ALERT_ONLY`** olarak sabitlenmiştir; hiçbir süreç kullanıcı açıkça etkinleştirmeden askıya alınmaz.

---

## Temel İlkeler

- **Varsayılan güvenli mod (`ALERT_ONLY`):** Kurulum ve yapılandırma geçişi hiçbir zaman otomatik müdahaleyi açmaz; `SUSPEND` yalnızca açık kullanıcı onayı ve korunan dizin seçimiyle etkinleştirilir.
- **Sıfır dosya içeriği, sıfır bulut telemetrisi:** Dosya içerikleri hiçbir zaman diske yazılmaz, loglanmaz veya dışarı aktarılmaz. Gelen ağ dinleyicisi ve self-updater yoktur.
- **Süreç kimliği ve geri alınabilir müdahale:** Yalnızca PID numarasına güvenilmez; olay anında `pidfd` / süreç başlangıç zamanı / `exe` doğrulaması ve kalıcı incident kaydı esastır. `SIGKILL`, otomatik dosya silme veya otomatik restore kapsam dışıdır.
- **Kanıta dayalı kaynak atfı:** Süreç adları ve komut satırları güvenilmeyen girdidir; kanıt yetersizse tahmin yerine `unknown` raporlanır.
- **Ayrıcalık ayrımı:** Ayrıcalıklı sistem servisi (`korud`), ayrıcalıksız kullanıcı oturumu ajanı (`koru-agent`) ve yerel CLI (`koructl`) ayrı ikili sınırlarında tutulur.
- **Şeffaf sınırlar:** CryoWall antivirüs veya çevrimdışı yedekleme yerine geçmez; opsiyonel Btrfs snapshot katmanı yedekleme veya sıfır veri kaybı garantisi değildir.

---

## Depo Yapısı

| Yol | Açıklama |
|---|---|
| `crates/koru-events` | Sürümlü (`v1`), sabit boyutlu olay/IPC şemaları ve kontrol-karakteri/yol/sır redaksiyon yardımcıları |
| `crates/koru-core` | Sürümlü yapılandırma ve `0 -> 1` migration, hata kataloğu (`KORU-E1001`..`E6002`), JSON yapısal loglama, sabit kapasiteli kuyruk/pencere yapıları, canary yaşam döngüsü (`canary/`), O(1) davranışsal risk motoru ve sınırlı entropi örnekleyici (`detection/`), sıcak yol dışı kaynak atfı (`attribution/`), saf Rust SHA-256 ve sentetik test sandbox koruyucusu |
| `crates/koru-platform` | Opsiyonel Cargo feature bayrakları (`fanotify`, `ebpf`, `btrfs`) arkasındaki Linux `fanotify` gözlem/izin/fail-safe adaptörü, `/proc`+`rpm` kaynak atfı toplayıcısı, canary `name_to_handle_at` yoklaması ve salt-okunur yetenek yoklaması |
| `crates/korud` | Ayrıcalıklı sistem servisi (`--check-config`, `--probe`, `--observe-ms`, `--restarted`) |
| `crates/koru-agent` | Ayrıcalıksız kullanıcı oturumu ajanı iskeleti (`systemd --user`, yerel Unix socket) |
| `crates/koructl` | Yerel CLI (`check-config`, `probe`, `error-codes`, `canary`, `emergency-status`) |
| `fuzz/` | `parse_event`, `parse_config`, `parse_ipc`, `parse_fanotify`, `parse_canary_registry`, `parse_replay_scenario` ve `parse_proc_attribution` için `cargo-fuzz` hedefleri |
| `tests/fixtures/` | Sentetik yapılandırma, olay, redaksiyon ve Faz 06 deterministik FP/FN replay senaryo setleri (`tests/fixtures/detection/`) |
| `poc/` | Linux `fanotify`, `pidfd`, `SO_PEERCRED` IPC, `systemd` hardening ve tek kullanımlık Fedora VM fizibilite PoC'leri |
| `docs/` | Ürün kapsamı, tehdit modeli, güvenlik gereksinimleri, KVKK/GDPR veri envanteri, mimari karar kayıtları (`docs/adr/`), hata kataloğu ve geliştirme rehberi |

---

## Hızlı Başlangıç (Geliştirme)

Gereksinimler: Linux (Fedora Workstation önerilir) ve `rust-toolchain.toml` ile sabitlenmiş Rust araç zinciri (`1.100.1`).

```bash
# Biçimlendirme ve lint (uyarılar hata sayılır)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# Birim, fixture, altın redaksiyon, fuzz-smoke ve soak testleri
cargo test --workspace --locked
cargo test --workspace --all-features --locked

# CLI hızlı kontrolleri (gerçek kullanıcı dosyalarına dokunmaz)
cargo run --locked -p korud -- --check-config
cargo run --locked -p koructl -- check-config tests/fixtures/valid_config_v1.toml
cargo run --locked -p koructl -- probe
cargo run --locked -p koructl -- error-codes

# Sıcak-yol mikro-benchmark (Criterion) ve sistem smoke harness'i
cargo bench -p koru-core --bench hot_path --locked
cargo run --release --locked -p koru-core --example bench_harness -- \
  --events 50000 --max-p95-us 500 --min-eps 5000

# Tedarik zinciri (lisans ve güvenlik açığı) denetimleri
cargo deny check
cargo audit
```

---

## Mevcut Durum

- [x] Ürün kapsamı, kullanıcı akışları ve başarı ölçütleri (`docs/PRODUCT_BRIEF.md`, `docs/USER_FLOWS.md`, `docs/SUCCESS_METRICS.md`)
- [x] Tehdit modeli, güvenlik gereksinimleri ve gizlilik veri envanteri (`docs/THREAT_MODEL.md`, `docs/SECURITY_REQUIREMENTS.md`, `docs/DATA_HANDLING.md`)
- [x] Teknik fizibilite PoC'leri ve mimari karar kayıtları (`poc/`, `docs/adr/ADR-001..010`, `docs/SUPPORT_MATRIX.md`)
- [x] Derlenebilir Rust workspace, yapılandırma/olay/IPC şemaları, redaksiyon/soak/fuzz/benchmark altyapısı ve CI iş akışı (`.github/workflows/ci.yml`)
- [x] Linux `fanotify` canlı dosya olayı toplayıcısı, kuyruk taşması / izin zaman aşımı fail-safe ve süreç kimlik önbelleği (`docs/EVENT_MODEL.md`, `docs/FANOTIFY_LIMITATIONS.md`)
- [x] Canary yaşam döngüsü yönetimi, self-trigger bastırma, crash/restart uzlaştırma ve doğrulanmış kaldırma (`docs/CANARY_DESIGN.md`, `docs/adr/ADR-005-canary-yerlesimi-ve-izin-modeli.md`)
- [x] Açıklanabilir O(1) davranışsal risk motoru, sınırlı entropi/magic-byte örneklemesi ve sıcak yol dışı kaynak atfı (`docs/DETECTION_MODEL.md`, `docs/ATTRIBUTION_MODEL.md`, `docs/adr/ADR-011-kaynak-atfi-kanit-modeli-ve-guven-duzeyleri.md`)
- [ ] `pidfd` müdahale/kurtarma motoru (opt-in suspend/resume, kalıcı incident günlüğü, acil kurtarma) ve opsiyonel eBPF/Btrfs/CLI/LLM katmanları

---

## Belgeler ve Güvenlik

- Mimari genel bakış: [docs/ARCHITECTURE_OVERVIEW.md](docs/ARCHITECTURE_OVERVIEW.md)
- Geliştirme ve bağımlılık rehberi: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)
- Hata kataloğu: [docs/ERROR_CATALOG.md](docs/ERROR_CATALOG.md)
- Tehdit modeli ve güvenlik gereksinimleri: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) · [docs/SECURITY_REQUIREMENTS.md](docs/SECURITY_REQUIREMENTS.md)
- Katkı ve güvenlik açığı bildirimi: [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md)

## Lisans

Kullanıcı alanı kodu ve belgeler **`MIT OR Apache-2.0`** çift lisansıyla sunulur ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)). Opsiyonel çekirdek alanı eBPF kaynakları (`*.bpf.c`) ayrı derleme birimi olarak **`Dual MIT/GPL`** lisanslıdır ([ADR-009](docs/adr/ADR-009-lisans-ve-ebpf-gpl-uyumu.md)).
