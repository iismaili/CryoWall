# ADR-UI-001: CyroWall Masaüstü GUI Teknoloji Seçimi ve Entegrasyon Mimarisi

- **Durum:** Onaylandı (Faz 01 — 2026-12-18)
- **Tarih:** 2026-12-18
- **Kapsam:** Faz 01–07 Masaüstü GUI (`cyrowall-ui`)
- **İlgili kararlar ve belgeler:**
  - [ADR-003](../adr/ADR-003-privileged-daemon-ve-kullanici-oturumu-arayuzu.md) — Ayrıcalıklı daemon ve kullanıcı oturumu ayrımı
  - [ADR-009](../adr/ADR-009-lisans-ve-ebpf-gpl-uyumu.md) — Lisans ve tedarik zinciri sınırları (`deny.toml`)
  - [ADR-013](../adr/ADR-013-cli-ve-dbus-bildirim-ux-paneli-karari.md) — CLI + D-Bus MVP ve gelecek yerel istemci sınırı
  - [IPC_PROTOCOL.md](../IPC_PROTOCOL.md) — Yerel Unix socket IPC v1 sözleşmesi
  - [DATA_HANDLING.md](../DATA_HANDLING.md) — `DH-01..DH-05` veri işleme ve redaksiyon kuralları
  - [REPO_DISCOVERY.md](../ui-roadmap/REPO_DISCOVERY.md) — Faz 00 depo keşif raporu

---

## 1. Bağlam ve Gerçek Depo Bulguları

Faz 00 keşif çalışmasında (`REPO_DISCOVERY.md`) doğrulanan somut depo ve hedef platform gerçekleri şunlardır:

1. **Mevcut UI yok:** `CryoWall` çalışma alanında (`Cargo.toml`, `Cargo.lock`) herhangi bir masaüstü GUI kodu veya UI crate bağımlılığı bulunmamaktadır (`site/` yalnızca statik web tanıtım sayfasıdır). Bu nedenle ikinci bir UI stack oluşturma riski yoktur; sıfırdan en küçük ve en güvenli yerel arayüz seçilecektir.
2. **Çekirdek %100 Rust ve sert tedarik zinciri kısıtları:**
   - Workspace (`cyrowall-events`, `cyrowall-core`, `cyrowall-platform`, `cyrowalld`, `cyrowall-agent`, `cyrowallctl`) Rust `edition = "2024"`, `rust-version = "1.100.1"`, `unsafe_code = "forbid"` ve `clippy::unwrap_used/expect_used/panic = "deny"` ile derlenir.
   - `deny.toml` yalnızca `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `Zlib` lisanslarına izin verir; çevrimdışı kilitli derleme (`cargo build --locked --offline`) ve Fedora RPM/SBOM üretimi (`scripts/build_fedora_rpm.sh`) zorunludur.
   - Yerel Cargo önbelleğinde herhangi bir Rust GUI crate'i (`iced`, `egui`, `slint`, `gtk4-rs`, `winit`, `tauri`) bulunmamaktadır.
3. **Python kontrol katmanı varsayımı doğrulaması:** `AGENTS.md` içindeki *"Python kontrol katmanı varsa PySide6/Qt değerlendirilebilir"* notu bir varsayım olarak incelendi. Gerçek depoda kontrol katmanı (`cyrowallctl`, `cyrowall-agent`) Python değil **Rust**'tır (Python yalnızca `scripts/` içindeki RPM doğrulama ve CycloneDX SBOM betiklerinde kullanılmaktadır). Ancak **Python 3 + PySide6 (Qt 6)**, kanıtlanmış başka bir nedenden ötürü — Fedora sistem paketi varlığı, sıfır Rust `Cargo.lock`/`deny.toml` etkisi ve doğrudan yerel `AF_UNIX` IPC v1 uyumluluğu — nesnel karşılaştırma sonucunda birinci aday olarak öne çıkmaktadır.
4. **Hedef masaüstü ve mevcut ortam:** Fedora Workstation 41–45 (KDE Plasma / GNOME, Wayland/X11, `x86_64` / `aarch64`). Yerel sistemde `PySide6 6.11.2` (`/usr/lib/python3.15/site-packages/PySide6`, headless `QT_QPA_PLATFORM=offscreen` + `QtTest` doğrulandı) ve `PyGObject` (`Gtk 4.0`) sistem paketi olarak halihazırda kuruludur.
5. **Mevcut IPC v1 sınırı:** `cyrowallctl` (`crates/cyrowallctl/src/ux_commands.rs`, `lifecycle_commands.rs`, `main.rs`) ve `cyrowall-agent` (`crates/cyrowall-agent/src/main.rs`) tüm canlı durum ve kontrol işlemlerini `/run/cyrowall/cyrowalld.sock` üzerinden 4 bayt big-endian uzunluk önekli `<= 4096 B` JSON (`IPC_SCHEMA_VERSION = 1`) çerçeveleriyle (`LocalIpcClient`) yürütmektedir.

---

## 2. Değerlendirilen Seçenekler

| Kriter | Seçenek A: **Python 3 + PySide6 (Qt 6 Widgets)** *(Önerilen)* | Seçenek B: Python 3 + PyGObject (GTK4) | Seçenek C: Rust Native GUI (`iced`/`egui`/`slint`/`gtk4-rs`) | Seçenek D: Electron / Tauri / WebView / Localhost HTTP |
|---|---|---|---|---|
| **Mevcut Rust `Cargo.lock` / `deny.toml` etkisi** | **Sıfır** (Rust çekirdeğine ve RPM çekirdek paketine dokunmaz) | **Sıfır** | **Yüksek** (100–300+ yeni crate, `deny.toml` lisans çakışmaları, çevrimdışı vendor şişmesi) | **Reddedilir** (`ADR-013` ve `AGENTS.md` yasağı) |
| **Çevrimdışı derleme / Fedora RPM uyumu** | Çok yüksek (Fedora sistem paketi `python3-pyside6`, ayrı opsiyonel `cyrowall-ui` alt paketi) | Yüksek (`python3-gobject` + `gtk4`) | Düşük (yerel cache'te GUI crate yok, dev vendor tarball gerekir) | Çok düşük (Chromium/WebKitGTK ağır bağımlılık) |
| **Hedef masaüstü uyumu (KDE Plasma & GNOME)** | **Çok yüksek** (`ADR-013` Qt yönlendirmesi, KDE Plasma yerel görünüm, GNOME/Wayland + HiDPI desteği) | Yüksek (GNOME yerel, KDE'de ikincil görünüm) | Orta (`egui` yerel masaüstü erişilebilirlik/tema kurallarından zayıf) | Düşük (yerel olmayan görünüm, yüksek RSS) |
| **Erişilebilirlik, klavye ve büyük liste performansı** | Yerleşik `QAccessible`, klavye odak/tab yönetimi, `QAbstractTableModel` sanallaştırma | Yerleşik GTK4/AT-SPI, `GtkListView` (daha fazla GLib/GObject boilerplate) | Çerçeveye göre değişir; `egui`/`iced` ekran okuyucu olgunluğu daha düşük | Ağır bellek tüketimi |
| **Otomatik GUI testi (headless)** | Yerleşik `unittest` + `PySide6.QtTest` (`QT_QPA_PLATFORM=offscreen`, ek paket yok) | GLib mainloop + Xvfb/headless kurulumu gerekir | Çerçeve özel test altyapısı gerekir | Karmaşık tarayıcı test yığını |
| **IPC v1 uyumluluğu** | Python stdlib (`socket` `AF_UNIX`, `struct`, `json`, `os`/`stat`) ile **sıfır** ek bağımlılık | Python stdlib ile sıfır ek bağımlılık | `cyrowall-events` tiplerini doğrudan paylaşır (tek artı) | Ağ/WebView köprü riski |
| **Güvenlik / ayrıcalık sınırı** | Ayrıcalıksız kullanıcı süreci (`euid != 0`), ağ yok, shell çağrısı yok | Aynı | Aynı | WebView/XSS/HTTP saldırı yüzeyi |

---

## 3. Karar

CyroWall masaüstü arayüzü (`cyrowall-ui`) için **Python 3 + PySide6 (Qt 6 Widgets)** seçilmiştir:

1. **Ayrı, ayrıcalıksız ince istemci paketi:** GUI kodu `ui/` dizini altında kendi Python modülü (`cyrowall_ui`) olarak yaşar; root olarak çalışmaz (`euid == 0` engellenir veya açık uyarıyla kısıtlanır), keyfi shell komutu, raw SQL, `sudo`, `pkexec`, `kill`, `SIGSTOP`, `SIGCONT` veya `systemctl` çağırmaz.
2. **Rust çekirdeği ve CLI dokunulmazlığı:** `crates/cyrowall-*`, `Cargo.lock`, `deny.toml` ve mevcut `cyrowallctl` CLI komutları değiştirilmez ve GUI'ye bağımlı hale getirilmez. Fedora paketlemesinde (Faz 07) GUI, ana `cyrowall` paketinden ayrı opsiyonel bir **`cyrowall-ui`** alt paketi (`Requires: cyrowall, python3-pyside6`) olarak paketlenir; böylece LGPLv3 dinamik sistem kütüphanesi olan `PySide6` Rust çekirdeğinin `MIT OR Apache-2.0` lisans ve `deny.toml` sınırlarını ihlal etmez.
3. **Doğrudan mevcut Unix Socket IPC v1 kullanımı:** GUI yalnızca yerel Unix Domain Socket (`/run/cyrowall/cyrowalld.sock`, test/sandbox için `--socket` ile override edilebilir) üzerinden `cyrowallctl` ve `cyrowall-agent` ile **bire bir aynı** IPC v1 çerçevelerini konuşur. Yerel HTTP/WebSocket portu açılmaz.
4. **Sıfır ek üçüncü taraf Python bağımlılığı:** `PySide6` dışında yalnızca Python standart kütüphanesi (`socket`, `struct`, `json`, `os`, `stat`, `dataclasses`, `enum`, `logging`, `unittest`) kullanılır.
5. **Katmanlı mimari (DTO → View-Model → Qt Widgets):**
   - `cyrowall_ui/ipc/`: Çerçeve doğrulama, `4096 B` tavanı, symlink/world-writable soket ön denetimi, `request_id` eşleme, `CYROWALL-E*` hata haritalama, read-only vs privileged zaman aşımı ayrımı.
   - `cyrowall_ui/state/`: Bağlantı yaşam döngüsü (`Connected`, `Connecting`, `Disconnected`, `Unauthorized`, `Degraded`, `StaleData`), salt-okunur sorgular için sınırlı backoff, mutasyonlarda **otomatik yeniden deneme yasağı**, iptal (`cancellation`) ve zaman damgalı bayat veri takibi.
   - `cyrowall_ui/viewmodels/`: Backend IPC DTO'larını UI widget'larından ayıran, redakte ve düz-metin garantili (`Qt.PlainText`) ince View-Model katmanı.
   - `cyrowall_ui/workers/`: Tüm IPC I/O işlemlerini UI thread'i dışına alan `QThread`/worker yürütücüsü.
   - `cyrowall_ui/views/`: Salt sunum + kullanıcı niyeti iletimi yapan Qt 6 Widgets ekranları.

---

## 4. Mevcut IPC v1 Sözleşmesi ve Faz 05–06 Boşluk Stratejisi

### 4.1 Doğrulanan Mevcut IPC v1 İşlemleri (`schema_version = 1`)
Faz 02, Faz 03 ve Faz 04'ün tamamı **mevcut `cyrowalld` IPC v1 üzerinde sıfır daemon değişikliğiyle** çalışır:
- **Salt-okunur (`UserReadOnly`, `polkit` gerektirmez, UID süzgeçli):**
  - `get_status` → `IpcResponse::Status`
  - `list_redacted_incidents { limit: 1..=16, open_only }` → `IpcResponse::RedactedIncidents`
  - `get_redacted_incident { incident_id }` → `IpcResponse::RedactedIncidentDetail`
  - `poll_notifications { since_seq, limit: 1..=8 }` → `IpcResponse::Notifications`
- **Ayrıcalıklı mutasyon (`PrivilegedPolkit`, açık kullanıcı onayı + `SO_PEERCRED` + fail-closed `pkcheck` + WAL audit):**
  - `protect_root { label, path, user_confirmed: true }` (`org.cyrowall.manage-scope`)
  - `unprotect_root { label, user_confirmed: true }` (`org.cyrowall.manage-scope`)
  - `request_mode_change { target_mode, user_confirmed: true, suspend_risk_acknowledged }` (`org.cyrowall.change-mode`)
  - `request_resume { incident_id, user_confirmed: true, confirm_ambiguous }` (`org.cyrowall.resume-process`)
  - `report_false_positive { incident_id, note }` (`org.cyrowall.review-incident`)

> Not: `register_agent` yalnızca `cyrowall-agent` D-Bus oturum ajanına aittir; masaüstü GUI kendini bildirim ajanı olarak kaydetmez (`agent_connected` metriğini bozmamak için `register_agent` çağırmaz).

### 4.2 Henüz IPC v1'de Olmayan Alanlar (Faz 05–06 Sınırı)
`REPO_DISCOVERY.md` §9.3'te belirlenen kapsam boşlukları (allowlist listeleme/yönetim, canary/snapshot salt-okunur durumu, olay listesi sayfalama/cursor, `incident explain`, `export-report`, daemon kapalıyken acil kurtarma) için iki kural benimsenir:
1. **Yeni protokol icat edilmez ve CLI kırılmaz:** Faz 02–04 boyunca mevcut IPC v1 değiştirilmez. GUI, IPC v1'de bulunmayan root-only/CLI işlemlerini (ör. `emergency-status`, `emergency-resume`, `--sensitive` adli inceleme, `snapshot restore-plan`, `export-report`) arka planda gizlice shell komutuyla çalıştırmaz; bunun yerine kullanıcıya açık durum bilgisi ve kopyalanabilir salt-metin CLI komut rehberi sunar.
2. **İsteğe bağlı, geriye uyumlu dar IPC genişletmesi (Faz 05–06 kararı):** Faz 05 veya Faz 06'da salt-okunur allowlist/canary/snapshot özeti veya cursor tabanlı sayfalama GUI içinde doğrudan gerekirse, bu yalnızca mevcut `IpcFrame` (`schema_version = 1`, `4096 B` tavanı, `UserReadOnly`/`PrivilegedPolkit` + `DH-04` redaksiyonu) kurallarına tam uyumlu, eski istemcileri kırmayan ek `IpcRequest`/`IpcResponse` varyantları olarak ayrı bir onaylı değişiklikle eklenir.

---

## 5. Güvenlik ve Risk Azaltma

- **Çift dil şema kayması riski:** Python IPC istemcisinin Rust `cyrowall-events` şemasıyla sapmasını önlemek için Faz 02'de gerçek `cyrowall-events` JSON çerçeveleriyle uyumlu altın (golden) şema sözleşme testleri ve yerel sandbox `cyrowalld` entegrasyon testi zorunlu tutulur.
- **Güvenilmeyen metin / enjeksiyon:** Tüm `process_comm_sanitized`, `reasons`, `attribution_evidence`, `protected_root_label`, `degraded_reasons` ve olası LLM açıklama metinleri kontrol karakterlerinden arındırılmış olsa dahi UI'da savunmacı biçimde yalnızca düz metin (`Qt.TextFormat.PlainText`) olarak gösterilir; zengin HTML/Markdown yorumlayıcısı kesinlikle kapatılır.
- **Süreç kimliği doğrulaması:** GUI hiçbir zaman ham PID ile süreç aksiyonu göndermez; `request_resume` yalnızca daemon'ın güçlü `ProcessIdentity` (`pidfd`, `start_time_ticks`, `exe` hash/doğrulama) kaydına bağlı `incident_id` üzerinden çalışır.
- **Daemon bağımsızlığı:** GUI penceresinin kapatılması veya çökmesi yalnızca kullanıcı oturumundaki istemciyi sonlandırır; `cyrowalld.service` ve `cyrowall-agent.service` koruması kesintisiz sürer.

---

## 6. Sonuçlar

- **Artılar:** Sıfır Rust/Cargo/lisans bozulması, Fedora KDE Plasma ve GNOME'da yerel görünüm + erişilebilirlik, çevrimdışı ortamda anında geliştirilebilir/test edilebilir (`PySide6 6.11.2` + `QtTest` hazır), CLI ve daemon ile %100 aynı veri kaynağı.
- **Eksi / Dikkat Noktası:** İki dil (Rust çekirdek + Python GUI) arasında IPC v1 JSON şema eşlemesi sözleşme testleriyle korunmalıdır; `PySide6` sistem paketi opsiyonel `cyrowall-ui` RPM alt paketiyle yönetilmelidir.
