# CyroWall — Faz 12 Güvenlik İncelemesi ve Sertleştirme Raporu

**Tarih:** 2026-12-18  
**Kapsam:** Tüm çalışma alanı (`cyrowall-events`, `cyrowall-core`, `cyrowall-platform`, `cyrowalld`, `cyrowall-agent`, `cyrowallctl`, `bpf/`, `packaging/systemd/`, `packaging/polkit/`, `fuzz/`).  
**Yöntem:** `.agents/skills/security-review/SKILL.md` rehberine göre güven sınırları, ayrıcalık geçişleri, yarış koşulları (PID reuse, TOCTOU, stale pidfd, disk-full, crash/restart), fail-safe davranışı, gizlilik/redaksiyon, kaynak atfı, aynı-UID saldırgan modeli ve tedarik zinciri incelemesi.

> [!IMPORTANT]
> Bu inceleme yalnızca statik kod incelemesi ve izole ayrıcalıksız sandbox testleriyle ürünün "tamamen güvenli" veya "üretime hazır" olduğunu **iddia etmez**. Aşağıda hem doğrulanan kontroller hem de henüz yürütülmemiş VM/üretim adımları açıkça ayrılmıştır.

---

## 1. Güven Sınırları ve Ayrıcalık Özeti

| Bileşen | Çalışma Ayrıcalığı | Güven Sınırı / İzolasyon | Doğrulanan Sertleştirme |
|---|---|---|---|
| **`cyrowalld`** | Ayrıcalıklı sistem servisi (`packaging/systemd/cyrowalld.service`) | Yalnızca `CAP_SYS_ADMIN CAP_KILL CAP_DAC_READ_SEARCH` (+ opsiyonel `CAP_BPF CAP_PERFMON`), `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`, `ProtectSystem=strict`, `NoNewPrivileges=yes`, `MemoryMax=64M`, `CPUQuota=25%`, `TasksMax=32` | `systemd-analyze security --offline=yes` → **`1.9 OK :-)`** *(Faz 02 taslağı `2.1` → `1.9`)* |
| **`cyrowall-agent`** | Ayrıcalıksız kullanıcı oturumu (`packaging/systemd/cyrowall-agent.service`) | Sıfır capability (`CapabilityBoundingSet=`), `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`, `MemoryMax=24M`, `CPUQuota=10%`, `TasksMax=16`, yalnızca redakte IPC özeti alır | `systemd-analyze security --offline=yes` → **`1.0 OK :-)`** |
| **`cyrowallctl`** | Standart kullanıcı (okuma) / `polkit` (`org.cyrowall.*`) / `root` (daemon'sız acil kurtarma) | `SO_PEERCRED` + fail-closed `pkcheck` (`allow_any=no`, `allow_inactive=no`, `allow_active=auth_admin_keep`/`auth_admin`) | `ipc_security_tests`, `ux_ipc_e2e`, `phase12_hardening_e2e` |
| **Yerel LLM adaptörü** | Ayrıcalıksız alt süreç (`euid != 0`) | Varsayılan kapalı; `env_clear()`, fail-closed `unshare -r -n` + `prlimit`, prompt `argv`'de yok, `<= 1024`/`<= 256` token | `llm_offline_tests`, `explainer_tests` |
| **eBPF (`bpf/`)** | Opsiyonel, salt-telemetri | `Dual MIT/GPL` ELF lisans ve bölüm doğrulama, `bpf_object__open_mem`, sinyal gönderemez | `ebpf_telemetry_tests` *(canlı verifier `VM-Pending`)* |
| **`unsafe` yüzeyi** | Workspace genelinde `#![forbid(unsafe_code)]` | Yalnızca 5 dar platform modülünde (`fanotify/sys.rs`, `response.rs`, `ipc.rs`, `ebpf/libbpf_loader.rs`, `btrfs/probe.rs`) audited syscall/FFI sarmalayıcıları; `cyrowall-core`, `cyrowall-events`, `cyrowalld`, `cyrowall-agent`, `cyrowallctl` **%0 `unsafe`** | `grep -rn "unsafe" crates/` doğrulandı |

---

## 2. Dizin ve Dosya İzinleri Denetimi

| Yol / Depo | Hedef İzin & Sahiplik | Kod Tarafı Denetim Durumu |
|---|---|---|
| IPC soket dizini (`/run/cyrowall`) & soket | `0755 root:root` dizin, `0666` soket + `SO_PEERCRED` + `polkit` (sandbox: `0700`/`0600`) | Symlink ve `0o002` (world-writable) reddi + sahip UID kontrolü (`crates/cyrowall-platform/src/ipc.rs`) |
| Yapılandırma (`/etc/cyrowall/cyrowall.toml`) | `0700` dizin / `0600` dosya | Symlink, `0o002` world-writable ve `> 256 KiB` reddi; `0600` + `O_NOFOLLOW` + `fsync` atomik yazım (**Faz 12'de kapatıldı: `SEC-P12-01/02/06`**) |
| Incident WAL günlüğü (`/var/lib/cyrowall/incidents/journal.jsonl`) | `0700` dizin / `0600` dosya | Symlink + `0o002` world-writable reddi, `0o077` → `0700` sıkılaştırma, SHA-256 hash zinciri + `fsync` (**Faz 12'de sertleştirildi: `SEC-P12-05`**) |
| Canary metadata (`/var/lib/cyrowall/canary/`) | `0700` dizin / `0600` dosya | Symlink + `0o002` world-writable reddi, `0o077` → `0700` sıkılaştırma, atomik `.tmp` kurtarma (**`SEC-P12-05`**) |
| Btrfs snapshot kökü & katalog (`/.cyrowall-snapshots`) | `0700 root:root` | `verify_snapshot_root_isolation` (`0700`, symlink yok, root sahipliği); katalog `O_NOFOLLOW` + `0600` + `fsync` |
| Loglar (`/var/log/cyrowall`) | `0700` (`LogsDirectoryMode=0700`, `UMask=0077`) | Redakte audit kayıtları (`RedactedAuditRecord`); dosya içeriği ve ham komut satırı yok (golden testli) |

---

## 3. SELinux Gereksinimleri ve Fedora Politikası (SELinux Kapatılmaz)

- **Değişmez kural:** CyroWall kod tabanında, birim dosyalarında ve betiklerde SELinux, Secure Boot veya kernel lockdown'ı devre dışı bırakan veya zayıflatan hiçbir çağrı yoktur (otomatik grep + test ile doğrulandı).
- **Fedora `Enforcing` politika/etiket gereksinimleri (Faz 13 paketleme + VM doğrulaması için netleştirildi):**
  - Çalıştırılabilirler (`/usr/libexec/cyrowalld`, `/usr/bin/cyrowall-agent`, `/usr/bin/cyrowallctl`): standart `bin_t` / özel `cyrowalld_exec_t` (Faz 13 `.te`/`.fc` modülüyle).
  - Kalıcı durum (`/var/lib/cyrowall(/.*)?`), log (`/var/log/cyrowall(/.*)?`), yapılandırma (`/etc/cyrowall(/.*)?`), çalışma zamanı soketi (`/run/cyrowall(/.*)?`) ve Btrfs snapshot kökü (`/.cyrowall-snapshots(/.*)?`): uygun kalıcı SELinux bağlamları + `restorecon`.
  - `fanotify_init`/`fanotify_mark` + `/proc/<pid>` + `pidfd_open`/`pidfd_send_signal` erişimleri ayrıcalıklı `cyrowalld` alanıyla sınırlıdır.
  - Opsiyonel `bpf()` sistem çağrısı SELinux `Enforcing` veya `lockdown=confidentiality` tarafından reddedilirse `cyrowalld` sessiz hata vermez; `CYROWALL-E3002:ebpf_verifier_rejected` kaydıyla `fanotify`-only moda düşer.
- **Doğrulama durumu:** Sandbox ortamında SELinux `Disabled` olduğu için canlı Fedora `Enforcing` AVC doğrulaması **`VM-Pending`** olarak işaretlenmiştir (`scripts/run_vm_soak_24h.sh`, `scripts/run_vm_ebpf_matrix.sh`).

---

## 4. Tespit Edilen Güvenlik Bulguları ve Düzeltme Planı

| ID | Önem | Konum (`dosya:satır`) | Bulgu | Durum & Düzeltme |
|---|---|---|---|---|
| **SEC-P12-01** | **Orta (Medium)** | `crates/cyrowalld/src/ipc_handler.rs:628-635, 832-838, 913-919` | `handle_mode_change`, `handle_protect_root` ve `handle_unprotect_root` disk yazımından (`persist_config`) **önce** `self.config = candidate` atıyordu; disk dolu/salt-okunur hatasında kullanıcıya hata dönerken bellek içi politika değişmiş kalıyordu. | **Kapatıldı (Faz 12):** Önce `persist_config_candidate(&candidate)` yürütülür; yalnızca atomik yazım başarılıysa `self.config` güncellenir (`phase12_hardening_e2e` ile doğrulandı). |
| **SEC-P12-02** | **Orta (Medium)** | `crates/cyrowalld/src/ipc_handler.rs:272-285` | `persist_config_if_configured` symlink denetimi, `0o600` izin kipi, `O_NOFOLLOW`, `fsync` ve hata durumunda `.toml.tmp` temizliği içermiyordu. | **Kapatıldı (Faz 12):** Üst dizin/hedef symlink & `0o002` reddi, `create_new + 0o600 + O_NOFOLLOW + sync_all`, hata anında `.tmp` silme ve üst dizin `fsync` eklendi. |
| **SEC-P12-03** | **Orta (Medium)** | `crates/cyrowalld/src/ipc_handler.rs:608-625, 900-906` | `SUSPEND + permission_gating=true` durumundan `mode off` / `alert-only` geçişinde (veya son kök çıkarıldığında) `permission_gating` otomatik `false` yapılmıyordu; `validate()` geçişi reddederek korumayı kapatmayı engelliyordu (`README §4 #15`). | **Kapatıldı (Faz 12):** `candidate.mode.is_non_blocking()` olduğunda `permission_gating = false` otomatik temizlenir (`phase12_hardening_e2e` ile doğrulandı). |
| **SEC-P12-04** | **Orta (Medium)** | `crates/cyrowalld/src/ipc_handler.rs:388-415` | `handle_get_status` içinde `journal.load_verified()` hatası `(0, 0)` ve `ServiceHealth::Healthy` olarak sessizce yutuluyordu (`README §4 #9` ihlali). | **Kapatıldı (Faz 12):** Bozuk/kurcalanmış WAL durumunda `ServiceHealth::Degraded`, `restart_recovery_pending = true` ve `journal_integrity_error` açıkça döndürülür. |
| **SEC-P12-05** | **Orta (Medium)** | `crates/cyrowall-core/src/response/journal.rs:1177-1207`, `crates/cyrowall-core/src/canary/registry.rs:281-295` | Önceden var olan incident ve canary dizinlerinde (ve `journal.jsonl` dosyasında) world-writable (`mode & 0o002`) denetimi yoktu. | **Kapatıldı (Faz 12):** `0o002` world-writable dizin/dosyalar kesin reddedilir; sahip olunan gevşek (`0o077`) dizinler `0700`'e sıkılaştırılır (`phase12_hardening_tests`). |
| **SEC-P12-06** | **Düşük (Low)** | `crates/cyrowalld/src/main.rs:84-98` | `load_config` boyut tavanı, symlink ve world-writable (`0o002`) kontrolü olmadan dosya okuyordu. | **Kapatıldı (Faz 12):** Symlink, `0o002` ve `> 256 KiB` yapılandırma dosyaları reddedilir (`phase12_hardening_e2e`). |
| **SEC-P12-07** | **Düşük (Low)** | `crates/cyrowall-platform/src/ipc.rs:155-164` | `LinuxPolkitAuthorizer::authorize` `pkcheck` çağrısında `env_clear()` ve zaman aşımı yoktu; asılı kalan `pkcheck` IPC döngüsünü kilitleyebilirdi. | **Kapatıldı (Faz 12):** `env_clear()` + sabit `PATH` + sınırlı `stderr` + zaman aşımı (5s/30s) ve fail-closed `UnavailableFailClosed` eklendi. |
| **SEC-P12-08** | **Düşük (Low)** | `crates/cyrowall-platform/src/btrfs/adapter.rs:116-160`, `crates/cyrowall-platform/src/attribution.rs:184-196` | `btrfs` ve `rpm` alt süreç çağrılarında `env_clear()` eksikti; `btrfs` `try_wait()` öncesi boru boşaltmadığı için `> 64 KiB` çıktıda deadlock riski vardı. | **Kapatıldı (Faz 12):** Her iki çağrıya `env_clear()` eklendi; `btrfs` alt sürecinde eşzamanlı ve boyut-tavanlı `stdout`/`stderr` boşaltma eklendi. |
| **SEC-P12-09** | **Düşük (Low)** | `packaging/systemd/cyrowalld.service`, `packaging/systemd/cyrowall-agent.service` | `cyrowalld.service` yalnızca Faz 02 taslağındaydı ve gereksiz `AF_NETLINK` içerip `IPAddressDeny=any` eksikti; `cyrowall-agent.service` `TasksMax` içermiyordu. | **Kapatıldı (Faz 12):** Sertleştirilmiş `packaging/systemd/cyrowalld.service` (`1.9 OK :-)`) eklendi ve `cyrowall-agent.service`'e `TasksMax=16` (`1.0 OK :-)`) eklendi. |

**Kritik / Yüksek Açık Bulgu Sayısı:** **`0`** (bulunan 5 Orta ve 4 Düşük bulgunun tamamı Faz 12'de kapatılıp regresyon testiyle doğrulandı).

---

## 5. Açık / Kabul Edilen Riskler ve Test Edilmeyen Alanlar

| Risk / Sınır | Sınıf | Mevcut Azaltım | Kalan Risk / Plan |
|---|---|---|---|
| **Aynı-UID `SIGCONT` yarış penceresi (`T-07`)** | Bilinen Mimari Risk (`ADR-010`) | Ayrıcalıklı daemon `poll_suspended_evasion` ile kaçışı tespit eder, bastırılamaz alarm üretir, WAL'a işler ve yeniden `SIGSTOP` gönderir. | İki yoklama aralığı (varsayılan `250 ms`) arasında saldırgan birkaç dosya daha yazabilir. `cgroup.freeze` v2 opt-in desteği MVP sonrası değerlendirilir. |
| **Çok yavaş (trickle) canary'siz saldırılar** | Tespit Sınırı | Uzun pencere / bağlamsal entropi ve canary yerleştirme. | 30 sn pencerede çok düşük hızda (ör. dakikada 1 dosya) ve canary atlayan şifreleme tespit edilmeyebilir (`USER_GUIDE.md` §10'da açıklandı). |
| **Root / kernel / firmware kompromisi** | Kapsam Dışı (`README §4 #14`) | Yok (sistem dışı çevrimdışı yedekleme önerilir). | Kullanıcı dokümanında açıkça belirtilmiştir. |
| **Tedarik zinciri taraması (`cargo deny`, `cargo audit`)** | Doğrulandı (çevrimdışı) | `bans ok, licenses ok, sources ok`; `cargo audit --no-fetch` (1630 advisory, 96 crate): **0 zafiyet** (`syn` 2.x/3.x yalnızca derleme/dev-dep uyarısı). | Faz 13/14'te güncel çevrimiçi advisory DB ile yeniden tarama + SBOM + imzalı RPM/tarball doğrulaması yapılacak. |
| **Canlı Fedora VM / 24 saat soak / SELinux Enforcing / Web sitesi** | `VM-Pending` / `Faz 14` | Tüm VM betikleri (`run_vm_pocs.sh`, `run_vm_ebpf_matrix.sh`, `run_vm_btrfs_tests.sh`, `run_vm_soak_24h.sh`) ve site/imza tarayıcı (`verify_release_and_site.py`) hazır ve self-testli. | Ayrıcalıklı Fedora Workstation VM'de 24 saat kesintisiz soak, canlı SELinux `Enforcing` AVC kontrolü, gerçek `CAP_SYS_ADMIN` `FAN_OPEN_PERM` / `CAP_BPF` verifier ve Faz 14'te statik web sitesi yayını sonrası canlı başlık taraması yürütülecektir. |
