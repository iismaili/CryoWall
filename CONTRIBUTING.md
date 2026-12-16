# CyroWall Katkı Rehberi (`CONTRIBUTING.md`)

CyroWall, Linux masaüstü (Fedora Workstation) için yerel, denetlenebilir ve en az ayrıcalıklı erken müdahale kalkanıdır.

## Lisans (ADR-009)
- Kullanıcı alanı Rust kodu, betikler ve belgeler **`MIT OR Apache-2.0`** çift lisansıyla sunulur (`LICENSE-MIT`, `LICENSE-APACHE`).
- Faz 08'de eklenecek çekirdek alanı eBPF kaynakları (`*.bpf.c`) ayrı derleme birimi olarak **`Dual MIT/GPL`** lisanslıdır.
- Katkı göndererek kodunuzun bu lisans koşulları altında dağıtılmasını kabul etmiş olursunuz.

## Sürümleme Yaklaşımı
- CyroWall **Semantic Versioning 2.0.0** (`MAJOR.MINOR.PATCH`) kullanır.
- MVP öncesi sürümler `0.MINOR.PATCH` olarak ilerler; yapılandırma (`config.schema_version`), olay (`event.schema_version`) ve IPC (`ipc.schema_version`) şemaları ayrıca açık tamsayı sürüm taşır ve geriye dönük migration test edilir.

## Branch Koruması ve İmzalı Commit Politikası
- `main` dalı korumalıdır: doğrudan push yasaktır, en az bir inceleme ve tüm zorunlu CI kontrollerinin (`fmt`, `clippy`, `test`, `deny`, `audit`, `perf-smoke`, `agent-config`, `gitleaks`, `fuzz-smoke`) geçmesi gerekir.
- Tüm commit'ler **SSH veya GPG ile imzalanmalı** (`git commit -S`) ve DCO (`Signed-off-by:`, `git commit -s`) taşımalıdır.
- Sürüm etiketleri (`vX.Y.Z`) imzalı etiket (`git tag -s`) ile oluşturulur; imzalama anahtarları hiçbir zaman repoya işlenmez.

## Geliştirme ve Doğrulama Adımları
Ayrıntılı kurulum için `docs/DEVELOPMENT.md` dosyasına bakın. Her PR öncesinde çalıştırın:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo audit
python3 scripts/check_agent_config.py
```

## Güvenlik ve Bağımlılık Kuralları
- Varsayılan mod `ALERT_ONLY` kalır; otomatik müdahale asla varsayılan açılmaz.
- Yeni bir `Cargo.toml` bağımlılığı eklemeden önce kullanım amacı, lisans uyumu (`deny.toml`) ve bakım maliyetini PR açıklamasında ve `docs/DEVELOPMENT.md`'de gerekçelendirin; `Cargo.lock` dosyasını güncelleyip commitleyin.
- Gerçek kullanıcı dosyalarına dokunan veya ağ bağlantısı açan testler eklemeyin.
- Yeni her ayrıştırıcı (parser) ile birlikte `fuzz/fuzz_targets/` altına eşlik eden fuzz hedefi ekleyin.
