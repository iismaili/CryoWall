# CyroWall — Faz 00 Depo Keşif Raporu (`REPO_DISCOVERY.md`)

**Tarih:** 2026-12-18
**Faz:** 00 — Depoyu Çek ve Keşfet (salt keşif; uygulama kodu değiştirilmedi)

---

## 1. Git ve Depo Özeti

| Alan | Değer |
|---|---|
| Remote (`origin`) | `https://github.com/iismaili/CryoWall.git` |
| Klonlanan yol | `./CryoWall` (boş yeni alt klasör; üst klasördeki yol haritası dosyalarına dokunulmadı) |
| Branch | `main` (`main...origin/main`) |
| Son commit | `3acaa59` — `docs(readme): add step-by-step Fedora RPM, source build, setup, and emergency recovery instructions` |
| Klon sonrası `git status` | Temiz (`## main...origin/main`, önceden mevcut değişiklik yok) |
| Proje adı | **CyroWall** (`v0.1.0`; tüm crate, ikili, systemd servisi, polkit ve belgelerde `CyroWall` / `cyrowall`) |
| Lisans | `MIT OR Apache-2.0` (opsiyonel eBPF: `Dual MIT/GPL`, `ADR-009`) |
| Hedef platform | Fedora Workstation 41–45 (KDE Plasma / GNOME, Linux 6.2+, `x86_64` / `aarch64`) |

### Depo İçi Kural/Belge Durumu
- Klonlanan `CryoWall` reposunda önceden `AGENTS.md`, `GEMINI.md`, `.agents/` veya `docs/ui-roadmap/` bulunmamaktaydı.
- Çakışma olmadığı doğrulandıktan sonra yol haritası paketi `CryoWall/docs/ui-roadmap/` altına eklendi.
- Mevcut mimari belgeler `docs/` altında (`ADR-001`..`ADR-015`, `IPC_PROTOCOL.md`, `ARCHITECTURE_OVERVIEW.md`, `SECURITY_REQUIREMENTS.md`, `DATA_HANDLING.md`, `V0_2_BACKLOG.md`).

---

## 2. Teknoloji Yığını, Klasör Yapısı ve Standartlar

- **Ana dil / araç zinciri:** Rust (`edition = "2024"`, `rust-toolchain.toml` ile sabitlenmiş `1.100.1`, yerel sistemde `rustc 1.100.1` / `cargo 1.100.1` kurulu).
- **Paket yöneticisi / build:** Cargo workspace (`Cargo.lock` kilitli, çevrimdışı derleme destekli: `--locked --offline`).
- **Sert lint ve tedarik zinciri politikaları:**
  - `Cargo.toml`: `unsafe_code = "forbid"`, `clippy::unwrap_used/expect_used/panic/todo/unimplemented = "deny"`.
  - `deny.toml`: Yalnızca `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `Zlib` lisanslarına ve `crates.io` kaynağına izin verir (copyleft lisansların kullanıcı alanına sızması engellenir).
- **Opsiyonel/yardımcı bileşenler:**
  - `bpf/`: C + `libbpf CO-RE` salt-telemetri eBPF programı (`Dual MIT/GPL`, varsayılan kapalı).
  - `scripts/`: Fedora RPM derleme, doğrulama ve CycloneDX 1.5 SBOM üretimi için Bash ve Python 3 betikleri.
  - `packaging/`: `systemd` servisleri, `polkit` politikası, D-Bus yapılandırması, SELinux modülü (`.te`/`.fc`), `tmpfiles`, `rpm/cyrowall.spec`.
  - `fuzz/`: 10 adet `cargo-fuzz` hedefi (`parse_ipc`, `parse_event`, `parse_config`, `parse_incident_journal`, vb.).
  - `site/`: Sıfır üçüncü taraf bağımlılıklı statik tanıtım sayfası (`index.html`, `style.css`).

### Workspace Crate'leri
| Crate | Tür | Rol |
|---|---|---|
| `crates/cyrowall-events` | lib | Sürümlü olay (`FileEvent`, `ProcessIdentity`), IPC v1 çerçeve (`IpcFrame`, `IpcRequest`, `IpcResponse`) ve metin sanitizasyon/redaksiyon şemaları |
| `crates/cyrowall-core` | lib | Yapılandırma, tespit motoru, canary, kaynak atfı, müdahale/journal, Btrfs snapshot katalog/restore planı, deterministik + opsiyonel yerel LLM açıklayıcı, UX bildirim/rapor yardımcıları |
| `crates/cyrowall-platform` | lib | Linux adaptörleri (`fanotify`, `pidfd`/sinyal, `SO_PEERCRED` + `polkit` IPC sunucu/istemci, D-Bus bildirim taşıyıcı, opsiyonel eBPF/Btrfs/LLM) |
| `crates/cyrowalld` | bin | Ayrıcalıklı sistem daemon'ı (`/usr/libexec/cyrowalld`, `cyrowalld.service`) |
| `crates/cyrowall-agent` | bin | Ayrıcalıksız kullanıcı oturumu D-Bus bildirim ajanı (`/usr/bin/cyrowall-agent`, `systemd --user`) |
| `crates/cyrowallctl` | bin | Yerel kontrol, doğrulama, olay inceleme ve daemon'sız acil kurtarma CLI'ı (`/usr/bin/cyrowallctl`) |

---

## 3. CLI Giriş Noktaları ve Doğrulanan Örnekler

- **`cyrowallctl` alt komutları (`crates/cyrowallctl/src/main.rs`):**
  - Canlı IPC / kontrol: `status`, `protect`, `unprotect`, `mode`, `events`, `resume`, `false-positive`, `allowlist (list|propose|add|remove)`, `export-report`
  - Doğrulama / tanılama: `check-config`, `probe`, `error-codes`, `inspect-status`, `health-check`, `diagnose`, `purge-data`
  - Yaşam döngüsü & kurtarma: `canary (status|init|reconcile|remove)`, `incident (list|show|resume|review|explain)`, `snapshot (status|list|correlate|inspect|restore-plan)`, `disable-protection`, `emergency-status`, `emergency-resume`
- **`cyrowalld` seçenekleri:** `--daemon`, `--config`, `--check-config`, `--probe`, `--socket`, `--serve-ms`, `--observe-ms`, `--restarted`, `--allow-unprivileged-sandbox`, `--polkit-mode`.
- **`cyrowall-agent` seçenekleri:** `--socket`, `--lang`, `--poll-interval-ms`, `--status`, `--once`, `--run-ms`, `--dry-run`, `--allow-unprivileged-sandbox`.

### Çalıştırılan Doğrulama Örnekleri (Başarılı)
- `cargo run --locked --offline -p cyrowallctl -- probe` → Linux `x86_64` (kernel `7.3.8-300.fc45`), `pidfd_supported: true`, `btf_vmlinux_present: true`, `btrfs_mounts_detected: 50` JSON çıktısı üretildi.
- `cargo run --locked --offline -p cyrowallctl -- check-config tests/fixtures/valid_config_v1.toml` → `VALID: schema_version=1 mode=AlertOnly protected_roots=1 excluded_paths=0 migrated=false`.
- `cargo run --locked --offline -p cyrowall-agent -- --status` → `ipc_schema_version: 1`, `privileged: false`, `desktop_env: "kde_plasma"`, `socket: "/run/cyrowall/cyrowalld.sock"`.
- `cargo run --locked --offline -p cyrowalld -- --check-config` → `OK: schema_version=1 mode=AlertOnly protected_roots=0 excluded_paths=0`.

---

## 4. Daemon, IPC Protokolü ve Yetki Modeli

- **Servis ayrımı (`ADR-003`):**
  - `cyrowalld.service`: Sistem servisi (`Type=notify`, `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `MemoryMax=64M`, `CPUQuota=25%`, asgari yetenekler: `CAP_SYS_ADMIN`, `CAP_KILL`, `CAP_DAC_READ_SEARCH`, opsiyonel `CAP_BPF`/`CAP_PERFMON`).
  - `cyrowall-agent.service`: `systemd --user` servisi, sıfır capability (`CapabilityBoundingSet=`), `PrivateNetwork=yes`, `AF_UNIX` yalnız yerel soket + oturum D-Bus (`MemoryMax=24M`). Ajanın/GUI'nin kapanması `cyrowalld` korumasını etkilemez.
- **Taşıma ve çerçeveleme (`docs/IPC_PROTOCOL.md`, `crates/cyrowall-events/src/ipc.rs`):**
  - Yalnız yerel Unix Domain Socket (`AF_UNIX`, `SOCK_STREAM`): `/run/cyrowall/cyrowalld.sock`. TCP/UDP veya localhost HTTP portu **yasaktır** (`ADR-013`).
  - Çerçeve: `4 B` big-endian `u32` uzunluk öneki + `1..=4096 B` UTF-8 JSON (`IpcFrame`, `schema_version = 1`, `#[serde(deny_unknown_fields)]`), okuma/yazma zaman aşımı `2000 ms`.
  - Kimlik ve hız sınırı: `SO_PEERCRED` `(pid, uid, gid)` + `/proc/<pid>/stat` `start_time_ticks`, `IpcRateLimiter` (UID başına `60 istek / 10 sn`), soket/dizin symlink ve `world-writable` reddi.
- **Mevcut IPC v1 İstekleri ve `polkit` Matrisi (`packaging/polkit/org.cyrowall.policy`):**
  - **Salt-okunur / oturum (`UserReadOnly`, UID süzgeçli, polkit gerektirmez):** `get_status`, `list_redacted_incidents` (en fazla `16` öğe), `get_redacted_incident`, `poll_notifications` (en fazla `8` öğe), `register_agent`.
  - **Ayrıcalıklı (`PrivilegedPolkit`, fail-closed `/usr/bin/pkcheck` + açık kullanıcı onayı + hash-zincirli WAL audit):**
    - `protect_root` / `unprotect_root` → `org.cyrowall.manage-scope` (`user_confirmed=true`)
    - `request_mode_change` → `org.cyrowall.change-mode` (`user_confirmed=true`, `SUSPEND` için ek `suspend_risk_acknowledged=true`)
    - `request_resume` → `org.cyrowall.resume-process` (`user_confirmed=true`, belirsiz sahiplikte ek `confirm_ambiguous=true`)
    - `report_false_positive` → `org.cyrowall.review-incident`
  - **Henüz IPC v1'de olmayan CLI/root-only işlemler:** `allowlist` (`org.cyrowall.manage-allowlist`), `--sensitive` kök ayrıntı (`org.cyrowall.view-sensitive`, IPC soketinden bilerek hiç gönderilmez), `canary`, `snapshot`, `incident explain`, `export-report`, `emergency-status` / `emergency-resume` (daemon kapalıyken `cyrowallctl` ile).

---

## 5. Temel Veri Modelleri

- **Olay ve süreç kimliği (`crates/cyrowall-events/src/event.rs`):** `FileEvent`, `EventSource`, `EventKind`, `ProcessIdentity` (`pid`, `uid`, `gid`, `start_time_ticks`, `pidfd_verified`, `untrusted_comm`, `confidence: AttributionConfidence`, `namespace_isolation: NamespaceIsolation`).
- **Koruma modu ve yapılandırma (`crates/cyrowall-core/src/config.rs`):** `OperationMode` / `OperationModeWire` (`OFF`, `OBSERVE`, `ALERT_ONLY` [varsayılan], `SUSPEND`), `ProtectedRootConfig` (`label`, `path`, `owner_uid`, `canary_subdir`).
- **Redakte IPC/Olay görünümleri (`crates/cyrowall-events/src/ipc.rs`):** `IpcResponse::Status` (`mode`, `health: ServiceHealth`, `protected_roots_count`, `protected_root_labels`, `open_suspended_count`, `unresolved_incidents_count`, `dropped_events_total`, `ebpf_active`, `privilege_degraded`, `restart_recovery_pending`, `active_canaries_count`, `degraded_reasons`, `agent_connected`), `RedactedIncidentSummary`, `RedactedIncidentDetailWire` (`risk_score`, `risk_level`, `exe_basename`, `reasons`, `attribution_evidence`, `stop_ownership`, `evasion_count`, `safe_actions`, `allowlist_suggestion_eligible`), `RedactedNotificationEvent`.
- **Olay günlüğü (`crates/cyrowall-core/src/response/journal.rs`):** `IncidentStatus` (`AlertOnly`, `SuspendPendingWriteAhead`, `Suspended`, `SuspendedAmbiguous`, `Resumed`, `ResumedEmergency`, `ExitedWhileSuspended`, `SuspendAborted`, `Reviewed`), `ManualReviewDecision`, `PersistedProcessIdentity`, SHA-256 hash zincirli WAL JSONL.
- **Canary (`crates/cyrowall-core/src/canary/registry.rs`):** `CanaryRecord` (`canary_id`, `root_label`, `owner_uid`, `slot`, `generation`, `position`, `format`, `state: CanaryState`, `FileHandleIdentity`).
- **Snapshot (`crates/cyrowall-core/src/snapshot/catalog.rs`):** `SnapshotRecord`, `SnapshotKind` (`PeriodicPreAttack`, `ManualUserRequested`, `PostIncidentDiagnostic`), `CreationHealth`, `SnapshotState`, iki aşamalı salt-okunur `inspect` + onaylı `restore-plan`.

---

## 6. Test, Lint, Format ve Paketleme Komutları

| Amaç | Komut | Faz 00 Doğrulama Sonucu |
|---|---|---|
| Tüm testler | `cargo test --workspace --locked` | **GEÇTİ** (188 geçti, 0 başarısız, 0 yoksayılan; `--offline` ile) |
| Opsiyonel özelliklerle test | `cargo test --workspace --all-features --locked` | CI kapısı |
| Format kontrolü | `cargo fmt --all -- --check` | **GEÇTİ** |
| Clippy (uyarılar hata) | `cargo clippy --workspace --all-targets --locked -- -D warnings` | **GEÇTİ** |
| Tedarik zinciri / lisans | `cargo deny check` & `cargo audit` | CI kapısı (`deny.toml`) |
| Derleme (release + fanotify) | `cargo build --release --locked --features fanotify` | RPM / geliştirici build |
| Fedora RPM + doğrulama | `bash scripts/build_fedora_rpm.sh <dir>` & `python3 scripts/verify_rpm_package.py <rpm>` | Çevrimdışı RPM + CycloneDX SBOM |

---

## 7. Mevcut UI Durumu (Framework Kararı Faz 01'e Bırakıldı)

- **Repodaki durum:** Masaüstü GUI kodu veya UI bağımlılığı **yoktur** (`Cargo.lock` içinde `gtk`/`qt`/`slint`/`iced`/`egui`/`tauri`/`electron`/`webview` bulunmamaktadır). `site/` yalnızca statik web sayfasıdır.
- **Mevcut mimari yönlendirme:** `ADR-013` ve `docs/V0_2_BACKLOG.md` P2 #8, olası bir masaüstü arayüzünün yerel HTTP sunucusu açmadan, yalnızca mevcut Unix socket IPC v1 (`docs/IPC_PROTOCOL.md`) ve `polkit` aksiyonları üzerinden çalışan ayrıcalıksız bir yerel istemci olmasını öngörür.
- **Yerel ortam gözlemi (bilgi amaçlı):** Geliştirme makinesinde Rust `1.100.1`, Python `3.15.2` (`PySide6`, `gi`/PyGObject, `tkinter` kurulu) ve KDE Plasma ortamı tespit edildi; `Qt6Widgets`/`gtk4` C `pkg-config` geliştirme başlıkları varsayılan kurulu değil.
- **Karar durumu:** Faz 00 kuralı gereği henüz hiçbir UI framework'ü seçilmedi veya dayatılmadı; seçenekler (ör. mevcut Rust workspace/IPC crate'lerini doğrudan yeniden kullanan yerel Rust GUI vs ayrı Python/PySide6 veya GTK istemcisi — `deny.toml` lisans/çevrimdışı RPM ve bellek bütçeleriyle birlikte) **Faz 01**'de değerlendirilecektir.

---

## 8. GUI'nin Dokunmaması Gereken Çekirdek Modüller

- `bpf/` (eBPF C programı ve ABI başlığı)
- `crates/cyrowall-core/src/{detection,canary,attribution,response,ebpf,snapshot,explainer,bounded.rs,sha256.rs,sandbox.rs}`
- `crates/cyrowall-platform/src/{fanotify,ebpf,btrfs,response.rs,canary_probe.rs,attribution.rs,llm.rs,systemd.rs}`
- `crates/cyrowalld/src/` güvenlik/yetki/polkit/SO_PEERCRED/WAL sınırları (Faz 01'de geriye uyumlu IPC v1 uzantısı gerekmedikçe dokunulmaz)
- `crates/cyrowallctl/src/` mevcut CLI komut ve çıkış sözleşmeleri
- `packaging/selinux/`, `packaging/polkit/org.cyrowall.policy` (mevcut aksiyonlar gevşetilmez)

---

## 9. Yol Haritası Paketi Varsayımları ile Gerçek Repo Farkları

1. **Repo adı vs proje adı:** GitHub URL'si `iismaili/CryoWall.git` (`CryoWall`), ancak repo içindeki tüm crate/ikili/servis/belge adları **`CyroWall`** (`cyrowall*`). Önceki adlandırma korunmalıdır.
2. **Dil ve teknoloji:** `AGENTS.md` içinde "Python kontrol katmanı varsa PySide6/Qt değerlendirilebilir" notu bir olasılık olarak geçer; gerçekte tüm çekirdek, daemon, ajan, IPC ve CLI **%100 Rust**'tır (Python yalnızca SBOM/RPM doğrulama betiklerinde kullanılır).
3. **IPC kapsam boşlukları:** Mevcut IPC v1 (`10` istek) Dashboard durumunu, redakte olay listesini (`<=16` sayfa), olay detayını, bildirim yoklamayı, korunan klasör ekleme/kaldırmayı, mod değiştirmeyi, süreç devam ettirmeyi ve yanlış pozitif bildirimini **halihazırda desteklemektedir**. Ancak GUI yol haritasının Faz 05–06'sında geçen bazı ek alanlar (ör. allowlist listeleme/yönetim, canary/snapshot salt-okunur durumu, olay listesi sayfalama/offset, `incident explain` veya `export-report`) mevcut IPC v1 çerçevesinde yer almamaktadır; bunların nasıl ele alınacağı (salt-okunur CLI/IPC kapsamı veya geriye uyumlu sürümlü dar IPC genişletmesi) **Faz 01**'de kararlaştırılmalıdır.
4. **CI iş akışında eski isim kalıntısı (risk/bulgu):** `CryoWall/.github/workflows/ci.yml` satır 74–83 ve 114'te eski `koru-core`, `korud`, `koructl`, `koru-agent` paket adları kalmıştır (yerel workspace'te paketler `cyrowall-*` şeklindedir). Faz 00 kuralı gereği dokunulmadı; ayrı bir düzeltme olarak not edildi.
5. **Çevrimdışı derleme ve lisans kapısı:** `deny.toml` (GPL/LGPL/belirsiz lisans engeli) ve çevrimdışı Fedora RPM/SBOM üretimi (`scripts/build_fedora_rpm.sh`), Faz 01'deki UI stack seçiminde birinci sınıf kısıttır.
