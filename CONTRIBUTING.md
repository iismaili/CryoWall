# CyroWall Katkı Rehberi (`CONTRIBUTING.md`)

CyroWall, Linux masaüstü (Fedora Workstation) için yerel, denetlenebilir ve en az ayrıcalıklı erken müdahale kalkanıdır.

## 1. Lisans (ADR-009)
- Kullanıcı alanı Rust kodu, betikler, paketleme ve belgeler **`MIT OR Apache-2.0`** çift lisansıyla sunulur ([LICENSE-MIT](./LICENSE-MIT), [LICENSE-APACHE](./LICENSE-APACHE)).
- Opsiyonel çekirdek alanı eBPF kaynağı (`bpf/cyrowall_telemetry.bpf.c`) ayrı derleme birimi olarak **`Dual MIT/GPL`** (`MIT OR GPL-2.0-only`) lisanslıdır ([docs/adr/ADR-009-lisans-ve-ebpf-gpl-uyumu.md](./docs/adr/ADR-009-lisans-ve-ebpf-gpl-uyumu.md)).
- Katkı göndererek kodunuzun bu lisans koşulları altında dağıtılmasını kabul etmiş olursunuz.

## 2. Hata ve Yanlış Pozitif Bildirimi (Kişisel Veri Güvenliği)
- **Güvenlik açıklarını herkese açık Issue olarak açmayın;** [SECURITY.md](./SECURITY.md) sürecini izleyin.
- Hata veya yanlış pozitif bildirirken `.github/ISSUE_TEMPLATE/` şablonlarını kullanın ve mümkünse redakte çıktı ekleyin:
  ```bash
  cyrowallctl export-report --kind bug_report --output cyrowall-report.json
  # veya servis tanılama için:
  sudo cyrowallctl diagnose
  ```
- **Asla** gerçek kullanıcı dosyaları, `/home/` tam yolları, ham komut satırları veya parolalar paylaşmayın.

## 3. Sürümleme ve Branch Politikası
- CyroWall **Semantic Versioning 2.0.0** (`MAJOR.MINOR.PATCH`) kullanır; yapılandırma, olay ve IPC şemaları açık tamsayı sürüm taşır.
- `main` dalı korumalıdır: doğrudan push yasaktır; en az bir inceleme ve tüm zorunlu CI kontrolleri (`fmt`, `clippy`, `test`, `deny`, `audit`, `perf-smoke`, `rpm-verify`, `site-audit`, `agent-config`, `gitleaks`, `fuzz-smoke`) geçmelidir.
- Tüm commit'ler **SSH veya GPG ile imzalanmalı** (`git commit -S`) ve DCO (`Signed-off-by:`, `git commit -s`) taşımalıdır. Sürüm etiketleri (`vX.Y.Z`) `git tag -s` ile oluşturulur; imzalama anahtarları hiçbir zaman repoya işlenmez.

## 4. PR Öncesi Yerel Doğrulama Adımları
Ayrıntılı mimari ve test rehberi için [docs/DEVELOPMENT.md](./docs/DEVELOPMENT.md) dosyasına bakın:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo deny check
cargo audit --no-fetch
python3 scripts/verify_release_and_site.py --self-test
python3 scripts/verify_release_and_site.py --site-dir site --headers-file site/_headers --check-docs
python3 scripts/check_agent_config.py
```

## 5. Güvenlik, Performans ve Bağımlılık Kuralları
- Varsayılan mod `ALERT_ONLY` kalır; otomatik müdahale asla varsayılan açılmaz.
- Yeni bir `Cargo.toml` bağımlılığı eklemeden önce kullanım amacı, lisans uyumu (`deny.toml`) ve bakım maliyetini PR açıklamasında ve `docs/DEVELOPMENT.md` / `THIRD_PARTY_NOTICES.md` içinde gerekçelendirin; `Cargo.lock` dosyasını güncelleyip commitleyin.
- Gerçek kullanıcı dosyalarına dokunan veya ağ bağlantısı açan testler eklemeyin.
- Yeni her ayrıştırıcı (parser) ile birlikte `fuzz/fuzz_targets/` altına eşlik eden fuzz hedefi ekleyin.
- Yeni bir performans veya güvenlik iddiası ekliyorsanız [docs/CLAIMS_LEDGER.md](./docs/CLAIMS_LEDGER.md) içine ilgili ölçüm/test kanıtını işleyin; kanıtlanamayan iddialar kullanmayın.
