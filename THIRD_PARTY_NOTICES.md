# CyroWall — Lisans ve Üçüncü Taraf Bildirimleri (`THIRD_PARTY_NOTICES.md`)

**Sürüm:** `0.1.0` · **Son güncelleme:** 2026-12-18  
**İlgili karar:** [ADR-009 (Lisans ve eBPF/GPL Uyumu)](./docs/adr/ADR-009-lisans-ve-ebpf-gpl-uyumu.md) · **Politika:** [deny.toml](./deny.toml)

---

## 1. CyroWall Lisans Yapısı

- **Kullanıcı alanı Rust kodları, betikler, paketleme ve belgeler:** **`MIT OR Apache-2.0`** çift lisansı ([LICENSE-MIT](./LICENSE-MIT), [LICENSE-APACHE](./LICENSE-APACHE)).
- **İsteğe bağlı çekirdek alanı eBPF C kaynağı (`bpf/cyrowall_telemetry.bpf.c`):** Çekirdek BPF yardımcılarıyla uyumluluk için ayrı derleme birimi olarak **`MIT OR GPL-2.0-only`** (`Dual MIT/GPL`, [ADR-009](./docs/adr/ADR-009-lisans-ve-ebpf-gpl-uyumu.md)). Kullanıcı alanı Rust bileşenleri eBPF nesnesine statik olarak bağlanmaz; yalnızca çalışma zamanında isteğe bağlı olarak `libbpf` üzerinden yükler ve `Dual MIT/GPL` lisans bölümünü doğrular.

---

## 2. SBOM ve Bağımlılık Doğrulaması

- Tüm bağımlılıklar [Cargo.lock](./Cargo.lock) dosyasında kilitlidir ve `cargo deny check` (`deny.toml`) ile lisans/kayıt/yasak denetiminden geçirilir.
- Deterministik CycloneDX 1.5 SBOM (`97` bileşen: `6` çalışma alanı crate'i + `90` kilitli üçüncü taraf crate + `1` isteğe bağlı `bpf/cyrowall_telemetry.bpf.c` dosyası) çevrimdışı olarak şu komutla üretilir:
  ```bash
  python3 scripts/generate_sbom.py --output cyrowall-0.1.0-sbom.cdx.json
  ```
- Fedora RPM paketinde SBOM `/usr/share/cyrowall/sbom/cyrowall-0.1.0-sbom.cdx.json` konumuna kurulur.

---

## 3. Doğrudan Workspace Bağımlılıkları

| Crate | Kapsam | Lisans | Amaç |
|---|---|---|---|
| `serde` | Runtime | `MIT OR Apache-2.0` | Sürümlü, `deny_unknown_fields` doğrulamalı şemalar |
| `serde_json` | Runtime | `MIT OR Apache-2.0` | Olay zarfı, WAL günlüğü ve `<= 4096 B` IPC JSON ayrıştırma |
| `toml` | Runtime | `MIT OR Apache-2.0` | Yapılandırma ayrıştırma ve `0 -> 1` migration |
| `thiserror` | Runtime | `MIT OR Apache-2.0` | Tipli hata kataloğu (`CYROWALL-E*`) |
| `tracing` | Runtime | `MIT` | Yapısal gözlemlenebilirlik ve redakte denetim olayları |
| `tracing-subscriber` | Runtime | `MIT` | Minimal özellikli JSON/metin log çıktısı |
| `clap` | Runtime | `MIT OR Apache-2.0` | `cyrowalld`, `cyrowall-agent` ve `cyrowallctl` CLI arayüzü |
| `libc` | Optional (`fanotify`) | `MIT OR Apache-2.0` | Dar platform sarmalayıcıları (`fanotify`, `pidfd`, `statfs`, Unix socket) |
| `criterion` | Dev-only | `MIT OR Apache-2.0` | Sıcak yol mikro-benchmark'ları (dağıtım ikililerine girmez) |
| `tempfile` | Dev-only | `MIT OR Apache-2.0` | İzole geçici test dizinleri (dağıtım ikililerine girmez) |

---

## 4. Kilitli Tüm Üçüncü Taraf Crate Bildirimleri (`Cargo.lock`, 90 Crate)

Aşağıdaki liste `cargo metadata --locked --format-version 1` çıktısından üretilmiştir. `deny.toml` yalnızca izin verilen permisif lisansları (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `Zlib`) kabul eder; çoklu lisanslı paketler CyroWall içinde permisif seçenekleri (`MIT` veya `Apache-2.0`) altında kullanılır.

| Crate | Sürüm | Lisans İfadesi | Kaynak |
|---|---|---|---|
| `aho-corasick` | `1.1.5` | `Unlicense OR MIT` | https://github.com/BurntSushi/aho-corasick |
| `anes` | `0.1.6` | `MIT OR Apache-2.0` | https://github.com/zrzka/anes-rs |
| `anstream` | `1.0.1` | `MIT OR Apache-2.0` | https://github.com/rust-cli/anstyle.git |
| `anstyle` | `1.0.15` | `MIT OR Apache-2.0` | https://github.com/rust-cli/anstyle.git |
| `anstyle-parse` | `1.0.1` | `MIT OR Apache-2.0` | https://github.com/rust-cli/anstyle.git |
| `anstyle-query` | `1.1.6` | `MIT OR Apache-2.0` | https://github.com/rust-cli/anstyle.git |
| `anstyle-wincon` | `3.0.12` | `MIT OR Apache-2.0` | https://github.com/rust-cli/anstyle.git |
| `autocfg` | `1.5.1` | `Apache-2.0 OR MIT` | https://github.com/cuviper/autocfg |
| `bitflags` | `2.13.2` | `MIT OR Apache-2.0` | https://github.com/bitflags/bitflags |
| `cast` | `0.3.0` | `MIT OR Apache-2.0` | https://github.com/japaric/cast.rs |
| `cfg-if` | `1.0.5` | `MIT OR Apache-2.0` | https://github.com/rust-lang/cfg-if |
| `ciborium` | `0.2.2` | `Apache-2.0` | https://github.com/enarx/ciborium |
| `ciborium-io` | `0.2.2` | `Apache-2.0` | https://github.com/enarx/ciborium |
| `ciborium-ll` | `0.2.2` | `Apache-2.0` | https://github.com/enarx/ciborium |
| `clap` | `4.6.10` | `MIT OR Apache-2.0` | https://github.com/clap-rs/clap |
| `clap_builder` | `4.6.10` | `MIT OR Apache-2.0` | https://github.com/clap-rs/clap |
| `clap_derive` | `4.6.9` | `MIT OR Apache-2.0` | https://github.com/clap-rs/clap |
| `clap_lex` | `1.1.2` | `MIT OR Apache-2.0` | https://github.com/clap-rs/clap |
| `colorchoice` | `1.0.6` | `MIT OR Apache-2.0` | https://github.com/rust-cli/anstyle.git |
| `criterion` | `0.5.1` | `Apache-2.0 OR MIT` | https://github.com/bheisler/criterion.rs |
| `criterion-plot` | `0.5.0` | `MIT/Apache-2.0` | https://github.com/bheisler/criterion.rs |
| `crunchy` | `0.2.4` | `MIT` | https://github.com/eira-fransham/crunchy |
| `either` | `1.19.0` | `MIT OR Apache-2.0` | https://github.com/rayon-rs/either |
| `equivalent` | `1.0.3` | `Apache-2.0 OR MIT` | https://github.com/indexmap-rs/equivalent |
| `errno` | `0.3.15` | `MIT OR Apache-2.0` | https://github.com/lambda-fairy/rust-errno |
| `fastrand` | `2.5.0` | `Apache-2.0 OR MIT` | https://github.com/smol-rs/fastrand |
| `getrandom` | `0.4.4` | `MIT OR Apache-2.0` | https://github.com/rust-random/getrandom |
| `half` | `2.7.1` | `MIT OR Apache-2.0` | https://github.com/VoidStarKat/half-rs |
| `hashbrown` | `0.17.2` | `MIT OR Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `heck` | `0.5.0` | `MIT OR Apache-2.0` | https://github.com/withoutboats/heck |
| `hermit-abi` | `0.5.3` | `MIT OR Apache-2.0` | https://github.com/hermit-os/hermit-rs |
| `indexmap` | `2.14.2` | `Apache-2.0 OR MIT` | https://github.com/indexmap-rs/indexmap |
| `is-terminal` | `0.4.17` | `MIT` | https://github.com/sunfishcode/is-terminal |
| `is_terminal_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | https://github.com/polyfill-rs/is_terminal_polyfill |
| `itertools` | `0.10.5` | `MIT/Apache-2.0` | https://github.com/rust-itertools/itertools |
| `itoa` | `1.0.19` | `MIT OR Apache-2.0` | https://github.com/dtolnay/itoa |
| `lazy_static` | `1.5.1` | `MIT OR Apache-2.0` | https://github.com/rust-lang-nursery/lazy-static.rs |
| `libc` | `0.2.191` | `MIT OR Apache-2.0` | https://github.com/rust-lang/libc |
| `linux-raw-sys` | `0.12.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | https://github.com/sunfishcode/linux-raw-sys |
| `matchers` | `0.2.0` | `MIT` | https://github.com/hawkw/matchers |
| `memchr` | `2.8.4` | `Unlicense OR MIT` | https://github.com/BurntSushi/memchr |
| `num-traits` | `0.2.19` | `MIT OR Apache-2.0` | https://github.com/rust-num/num-traits |
| `once_cell` | `1.21.4` | `MIT OR Apache-2.0` | https://github.com/matklad/once_cell |
| `once_cell_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | https://github.com/polyfill-rs/once_cell_polyfill |
| `oorandom` | `11.1.5` | `MIT` | https://hg.sr.ht/~icefox/oorandom |
| `pin-project-lite` | `0.2.19` | `Apache-2.0 OR MIT` | https://github.com/taiki-e/pin-project-lite |
| `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | https://github.com/dtolnay/proc-macro2 |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | https://github.com/dtolnay/quote |
| `r-efi` | `7.2.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` *(MIT/Apache-2.0 kullanılır)* | https://github.com/r-efi/r-efi |
| `regex` | `1.13.2` | `MIT OR Apache-2.0` | https://github.com/rust-lang/regex |
| `regex-automata` | `0.4.19` | `MIT OR Apache-2.0` | https://github.com/rust-lang/regex |
| `regex-syntax` | `0.8.12` | `MIT OR Apache-2.0` | https://github.com/rust-lang/regex |
| `rustix` | `1.1.6` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | https://github.com/bytecodealliance/rustix |
| `same-file` | `1.0.6` | `Unlicense/MIT` | https://github.com/BurntSushi/same-file |
| `serde` | `1.0.230` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_core` | `1.0.230` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_derive` | `1.0.230` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_json` | `1.0.157` | `MIT OR Apache-2.0` | https://github.com/serde-rs/json |
| `serde_spanned` | `0.6.9` | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `sharded-slab` | `0.1.7` | `MIT` | https://github.com/hawkw/sharded-slab |
| `strsim` | `0.11.1` | `MIT` | https://github.com/rapidfuzz/strsim-rs |
| `syn` | `2.0.119` | `MIT OR Apache-2.0` | https://github.com/dtolnay/syn |
| `syn` | `3.0.10` | `MIT OR Apache-2.0` | https://github.com/dtolnay/syn |
| `tempfile` | `3.27.0` | `MIT OR Apache-2.0` | https://github.com/Stebalien/tempfile |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | https://github.com/dtolnay/thiserror |
| `thiserror-impl` | `2.0.21` | `MIT OR Apache-2.0` | https://github.com/dtolnay/thiserror |
| `thread_local` | `1.1.10` | `MIT OR Apache-2.0` | https://github.com/Amanieu/thread_local-rs |
| `tinytemplate` | `1.2.1` | `Apache-2.0 OR MIT` | https://github.com/bheisler/TinyTemplate |
| `toml` | `0.8.23` | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `toml_datetime` | `0.6.11` | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `toml_edit` | `0.22.27` | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `toml_write` | `0.1.2` | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `tracing` | `0.1.44` | `MIT` | https://github.com/tokio-rs/tracing |
| `tracing-attributes` | `0.1.31` | `MIT` | https://github.com/tokio-rs/tracing |
| `tracing-core` | `0.1.36` | `MIT` | https://github.com/tokio-rs/tracing |
| `tracing-serde` | `0.2.0` | `MIT` | https://github.com/tokio-rs/tracing |
| `tracing-subscriber` | `0.3.23` | `MIT` | https://github.com/tokio-rs/tracing |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | https://github.com/dtolnay/unicode-ident |
| `utf8parse` | `0.2.2` | `Apache-2.0 OR MIT` | https://github.com/alacritty/vte |
| `valuable` | `0.1.1` | `MIT` | https://github.com/tokio-rs/valuable |
| `walkdir` | `2.5.1` | `Unlicense/MIT` | https://github.com/BurntSushi/walkdir |
| `winapi-util` | `0.1.11` | `Unlicense OR MIT` | https://github.com/BurntSushi/winapi-util |
| `windows-link` | `0.101.0` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-link` | `0.2.1` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.101.0` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.61.2` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `winnow` | `0.7.15` | `MIT OR Apache-2.0` | https://github.com/winnow-rs/winnow |
| `zerocopy` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | https://github.com/google/zerocopy |
| `zerocopy-derive` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | https://github.com/google/zerocopy |
| `zmij` | `1.0.23` | `MIT` | https://github.com/dtolnay/zmij |

> **Not:** `windows-*` ve `hermit-abi` crate'leri yalnızca geçişli `Cargo.lock` çözümlemesinde yer alır; Linux `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu` derlemelerine bağlanmaz.
