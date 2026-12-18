# CyroWall Masaüstü UI Teknik Şartnamesi ve Entegrasyon Sözleşmesi (`UI_SPEC.md`)

- **Faz:** 01 — UI Mimarisi ve Entegrasyon Sözleşmesi
- **Tarih:** 2026-12-18
- **İlgili karar:** [ADR-UI-001](../decisions/ADR-UI-001.md) (`Python 3 + PySide6 (Qt 6 Widgets)`)
- **Referanslar:** [IPC_PROTOCOL.md](../IPC_PROTOCOL.md) · [ERROR_CATALOG.md](../ERROR_CATALOG.md) · [DATA_HANDLING.md](../DATA_HANDLING.md) · [REPO_DISCOVERY.md](./REPO_DISCOVERY.md)

---

## 1. CLI ve Daemon ile Ortak Veri Kaynağı Doğrulaması

`cyrowall-ui`, `cyrowallctl` ve `cyrowall-agent` ile **bire bir aynı** yerel Unix Domain Socket (`AF_UNIX`, `SOCK_STREAM`, varsayılan `/run/cyrowall/cyrowalld.sock`) ve IPC v1 çerçeve şemasını (`IPC_SCHEMA_VERSION = 1`, `MAX_IPC_FRAME_BYTES = 4096`) kullanır:

| GUI İşlemi | IPC v1 İsteği (`payload.type`) | Eşdeğer `cyrowallctl` Komutu | Doğrulanan Kaynak (`CryoWall`) |
|---|---|---|---|
| Dashboard durum özeti | `get_status` | `cyrowallctl status` | `crates/cyrowallctl/src/ux_commands.rs:68` |
| Olay/uyarı listesi (≤16) | `list_redacted_incidents` | `cyrowallctl events` | `crates/cyrowallctl/src/ux_commands.rs:439` |
| Tekil olay detayı | `get_redacted_incident` | `cyrowallctl incident show <id>` | `crates/cyrowallctl/src/ux_commands.rs:550` |
| Canlı uyarı akışı (opsiyonel) | `poll_notifications` | *(cyrowall-agent: `main.rs:230`)* | `crates/cyrowall-agent/src/main.rs:230` |
| Koruma modu değiştirme | `request_mode_change` | `cyrowallctl mode <mod> --confirm` | `crates/cyrowallctl/src/ux_commands.rs:363` |
| Askıdaki süreci devam ettirme | `request_resume` | `cyrowallctl resume <id> --confirm` | `crates/cyrowallctl/src/ux_commands.rs:590` |
| Yanlış pozitif bildirimi | `report_false_positive` | `cyrowallctl false-positive <id>` | `crates/cyrowallctl/src/ux_commands.rs:695` |
| Korunan klasör ekleme | `protect_root` | `cyrowallctl protect <yol> --confirm` | `crates/cyrowallctl/src/ux_commands.rs:123` |
| Korunan klasör kaldırma | `unprotect_root` | `cyrowallctl unprotect <etiket> --confirm` | `crates/cyrowallctl/src/ux_commands.rs:239` |

**Değişmezler:**
- GUI asla root (`euid == 0`) olarak çalışmaz; ayrıcalıklı kararlar `cyrowalld` + `SO_PEERCRED` + `polkit` (`pkcheck`) tarafından verilir.
- GUI asla keyfi shell komutu, `sudo`, `pkexec`, `kill`, `SIGSTOP`, `SIGCONT`, `systemctl` veya raw SQL çalıştırmaz.
- GUI `register_agent` isteğini göndermez; bu istek `cyrowall-agent` D-Bus oturum ajanına ayrılmıştır.
- GUI'nin kapanması veya çökmesi `cyrowalld` korumasını etkilemez.

---

## 2. IPC v1 Sözleşmesi: Salt-Okunur vs Kritik Mutasyon Ayrımı

### 2.1 İstek Sınıflandırması

| Sınıf | İstekler | `polkit` Aksiyonu | Açık Onay | Otomatik Yeniden Deneme |
|---|---|---|---|---|
| **Read-Only (`UserReadOnly`)** | `get_status`, `list_redacted_incidents`, `get_redacted_incident`, `poll_notifications` | Yok (UID süzgeçli) | Hayır | Yalnızca bağlantı/okuma kopmasında sınırlı backoff |
| **Kritik Mutasyon (`PrivilegedPolkit`)** | `request_mode_change` | `org.cyrowall.change-mode` | `user_confirmed=true` (+ `SUSPEND` için `suspend_risk_acknowledged=true`) | **KESİNLİKLE YASAK (0 retry)** |
| **Kritik Mutasyon (`PrivilegedPolkit`)** | `request_resume` | `org.cyrowall.resume-process` | `user_confirmed=true` (+ belirsiz sahiplikte `confirm_ambiguous=true`) | **KESİNLİKLE YASAK (0 retry)** |
| **Kritik Mutasyon (`PrivilegedPolkit`)** | `protect_root`, `unprotect_root` | `org.cyrowall.manage-scope` | `user_confirmed=true` | **KESİNLİKLE YASAK (0 retry)** |
| **Kritik Mutasyon (`PrivilegedPolkit`)** | `report_false_positive` | `org.cyrowall.review-incident` | Kullanıcı gönderim onayı | **KESİNLİKLE YASAK (0 retry)** |

### 2.2 Çerçeveleme, Sürümleme, `request_id`, Zaman Aşımı ve İptal

- **Soket ön doğrulaması (`verify_socket_endpoint` eşdeğeri):** Her bağlantı öncesi üst dizinin ve soket dosyasının symlink olmadığı (`lstat`), üst dizinin `world-writable` olmadığı (`mode & 0o002 == 0`), hedefin `S_ISSOCK` olduğu ve üretim modunda soket sahibinin `uid == 0` olduğu doğrulanır (`--allow-unprivileged-sandbox` yalnızca test/geliştirme soketlerinde izin verir).
- **Kablo biçimi:** `4 B` big-endian `u32` uzunluk + `1..=4096 B` UTF-8 JSON (`IpcFrame`: `schema_version = 1`, `request_id: u64`, `body: { direction, payload }`). Kısa bağlantı başına tek istek/tek yanıt (`LocalIpcClient` ile bire bir aynı yaşam döngüsü).
- **`request_id` kuralı:** İstemci oturum başına `1`'den başlayan monotonik artan `u64` sayaç kullanır. Gelen yanıtın `request_id` değeri `0` değilse gönderilen `request_id` ile bire bir eşleşmelidir; eşleşmeyen çerçeveler protokol hatası olarak reddedilir.
- **Protokol sürüm denetimi:** `schema_version != 1` veya beklenmeyen/eksik alanlar anında `SchemaMismatch` hatasına eşlenir; durum tahmin edilmez.
- **Zaman aşımları:**
  - `UserReadOnly`: bağlanma + yazma + okuma toplam **`2000 ms`** (`DEFAULT_IPC_IO_TIMEOUT` ile uyumlu).
  - `PrivilegedPolkit`: bağlanma/yazma **`2000 ms`**, yanıt bekleme **`30 000 ms`** (masaüstü `polkit` parola diyaloğu penceresi için); süre aşımında istek iptal edilir, kullanıcıya *"Zaman aşımı — durum doğrulanamadı, lütfen durumu yenileyin"* gösterilir ve **asla** otomatik tekrarlanmaz.
- **Hız sınırı ve yoklama bütçesi:** `cyrowalld` sınırı UID başına `60 istek / 10 sn`'dir. UI otomatik yoklaması normal durumda **en fazla 3–5 sn'de bir `get_status`** (≈ `2–3 istek / 10 sn`) gönderir; pencere arka plandayken veya bağlantı kopukken backoff uygulanır.
- **Sınırlı yeniden bağlanma (yalnızca Read-Only):** Bağlantı kopmasında üstel geri çekilme: `1 s → 2 s → 4 s → 8 s → 15 s (tavan)`, manuel **"Yeniden Bağlan / Yenile"** düğmesi backoff'u sıfırlar.
- **İptal (`cancellation`):** Aktif worker görevleri `QThread`/cancel token ile izlenir; ekran değişimi veya uygulama kapanışında bekleyen okuma istekleri iptal edilip soket temiz kapatılır.

### 2.3 Hata Kodu Eşleme Tablosu

| Kaynak / Hata Kodu | UI Durumu | Kullanıcıya Gösterilen Özet & Güvenli Davranış |
|---|---|---|
| `ENOENT` / `ECONNREFUSED` | `Disconnected` | `Bağlantı yok — cyrowalld servisi erişilemiyor`. Koruma durumu **"Bilinmiyor"** gösterilir; mutasyon düğmeleri kilitlenir. |
| `EACCES` / `EPERM` (soket) | `Unauthorized` | `Soket erişim izni yok`. Koruma durumu **"Bilinmiyor"** gösterilir. |
| `CYROWALL-E3001` | `Unauthorized` (eylem) / `Degraded` | `Yetkilendirme reddedildi (polkit)` veya eksik capability. Önceki durum korunur; tekrar deneme otomatik yapılmaz. |
| `CYROWALL-E2002` | `ProtocolError` / `RateLimited` | `IPC şema/boyut veya hız sınırı hatası`. Kısa soğuma uygulanır; sürüm uyumu kontrolü önerilir. |
| `CYROWALL-E4001` | `Degraded` (kritik şerit) | `Olay kuyruğu taştı — olay kaybı oluştu`. Otomatik `SUSPEND` daemon tarafından `ALERT_ONLY`'ye düşürülmüştür. |
| `CYROWALL-E5001` | Eylem hatası (dialog) | `Süreç kimliği doğrulanamadı (PID/start_time/pidfd uyuşmazlığı)`. Sinyal iptal edildi; olay incelemesi önerilir. |
| `CYROWALL-E5002` | `Degraded` (kritik şerit) | `Incident günlüğü bütünlük/yazım hatası`. Otomatik `SUSPEND` engellidir; `cyrowallctl emergency-status` önerilir. |
| `CYROWALL-E1003` | Eylem hatası (form) | `Geçersiz koruma sınırı` (ör. `/`, sistem dizini veya boş kapsamda `SUSPEND`). Formda açık açıklama gösterilir. |
| `CYROWALL-E5003` / `E5004` | Uyarı şeridi | Canary veya opsiyonel Btrfs snapshot ön kontrol uyarısı; ana koruma akışı görünür biçimde raporlanır. |
| `Timeout` / `TruncatedFrame` | `StaleData` veya eylem hatası | Read-only çağrıda son veri `Bayat (Stale)` olarak işaretlenir; mutasyonda durum `get_status` ile yeniden okunur. |

---

## 3. Bağlantı, Durum Makinesi ve View-Model Katmanı

### 3.1 Uygulama Bağlantı Durumları

```text
[Connecting] --(get_status OK, Healthy)--------------> [Connected: Healthy]
     |       --(get_status OK, Degraded/Observe)-----> [Connected: Degraded]
     |       --(ENOENT / ECONNREFUSED / timeout)-----> [Disconnected]
     |       --(EACCES / EPERM)----------------------> [Unauthorized]
     v
[Connected:*] --(1 başarısız poll; son veri < 15 sn)-> [StaleData] (son zaman damgasıyla uyarı)
[StaleData]   --(ardışık başarısızlık >= 2)----------> [Disconnected] (koruma durumu = Bilinmiyor)
[Disconnected]--(backoff veya manuel Yenile OK)------> [Connected:*]
```

**Temel UI durum kuralları:**
- Her ekran şu 5 alt durumu birbirinden açıkça ayırır: **Loading**, **Empty**, **Error**, **Disconnected**, **StaleData**.
- `Disconnected`, `Connecting` veya `Unauthorized` durumlarında koruma modu, korunan kök sayısı veya askıda süreç sayısı **asla tahmin edilmez ve önceki başarılı oturumdan "Aktif" gibi gösterilmez**; açıkça **`Bağlantı yok / Durum bilinmiyor`** gösterilir.
- `StaleData` durumunda yalnızca kısa geçici pencerede (`<= 15 sn`) son bilinen değerler soluk/uyarı şeridi ve **"Son güncelleme: HH:MM:SS (bayat veri)"** etiketiyle gösterilir; ardından `Disconnected` durumuna geçilir.
- **Daemon başlıyor / durdu ayrımı:** İlk açılışta kısa `Connecting (Servis bağlantısı kuruluyor...)` durumu gösterilir; ilk yoklama başarısızsa `Disconnected (Servis durmuş veya soket yok)` durumuna düşülür ve `restart_recovery_pending == true` geldiğinde **"Daemon yeniden başladı — askıdaki süreç kurtarma kontrolü bekleniyor"** şeridi gösterilir.

### 3.2 İnce View-Model ve İş Parçacığı (Threading) Mimarisi

```text
+--------------------+      +-----------------------+      +-------------------------+
| Qt Widgets (Views) | <--- | ViewModels (State +   | <--- | Background IPC Worker   |
| (UI Thread ONLY)   | ---> | PlainText Formatting) | ---> | (QThread, AF_UNIX IPC)  |
+--------------------+      +-----------------------+      +-------------------------+
                                       ^                              |
                                       | (Immutable DTOs)             v
                                       +------------------- [cyrowalld.sock (v1)]
```

- **DTO izolasyonu:** `cyrowall_ui/ipc/dto.py` içindeki değişmez (`@dataclass(frozen=True)`) wire DTO'ları hiçbir Qt widget'ına doğrudan bağlanmaz.
- **View-Model dönüştürme:** `cyrowall_ui/viewmodels/` DTO'ları ekran dostu, sabit metinli, güvenli View-Model nesnelerine dönüştürür (ör. `OperationModeWire.ALERT_ONLY` → ikon + `"Yalnızca Uyarı (ALERT_ONLY)"`, `AttributionConfidence.LOW` → `"Düşük güven"`).
- **UI thread kuralı:** Hiçbir soket bağlantısı, disk `stat` çağrısı veya bekleme UI thread'inde yapılmaz.

---

## 4. Hassas Dosya Yolu, Güvenilmeyen Metin ve Loglama Politikası (`DH-01..DH-05`)

1. **Dosya içeriği ve tam yol sıfır sızıntı (`DH-01`, `DH-04`):**
   - `cyrowalld` IPC v1 üzerinde zaten yalnızca redakte edilmiş alanları (`protected_root_label`, `exe_basename`, `process_comm_sanitized`, `affected_file_count`, `reasons`) gönderir; tam incident dosya yolları ve dosya içerikleri GUI'ye hiç ulaşmaz.
   - Root-only `--sensitive` verisi GUI'den okunmaz; kullanıcı gerekirse `cyrowallctl incident show <id> --sensitive` CLI akışına yönlendirilir.
2. **Korunan klasör seçimi (`protect_root`) için yol politikası:**
   - Kullanıcı yeni korunan klasör seçerken (`QFileDialog`) seçilen yerel yol yalnızca `protect_root` IPC isteğinde gönderilir; ön doğrulamada symlink, `/`, `/etc`, `/usr`, `/var`, `/proc`, `/sys`, `/dev`, `/run`, `> 512 B` yolları engellenir.
   - Gönderim sonrasında liste ve panellerde daemon'ın döndürdüğü **`protected_root_label`** gösterilir.
3. **GUI yerel loglama kuralı:**
   - GUI uygulama loglarına (stderr/dosya) kullanıcı dosya yolları, ev dizini kullanıcı adları, `note` içerikleri, süreç argümanları veya kişisel veriler **asla yazılmaz**.
   - Yalnızca `request_id`, IPC istek tipi (`get_status`, `request_mode_change` vb.), süre (ms), `CYROWALL-E*` hata kodu ve bağlantı durum geçişleri loglanır.
4. **Güvenilmeyen girdi / enjeksiyon koruması:**
   - Süreç adları (`process_comm_sanitized`), `exe_basename`, `reasons`, `attribution_evidence`, `degraded_reasons` ve ileride gösterilebilecek herhangi bir LLM açıklama metni **güvenilmeyen veri** kabul edilir.
   - Tüm etiket/tablo/detay alanlarında kontrol karakterleri (`\x00-\x1f`, `\x7f`, ANSI kaçışları) temizlenir ve Qt bileşenlerinde **yalnızca `Qt.TextFormat.PlainText`** kullanılır (HTML/RichText/Markdown kesinlikle kapalıdır).
   - Olası yerel LLM açıklamaları (Faz 06'da opsiyonel salt-okunur) hiçbir zaman eylem tetikleyemez veya güvenlik kararının yerine geçemez.

---

## 5. Ekran Wireframe'leri ve Veri Alanı Eşlemesi

### 5.1 Uygulama Kabuğu (App Shell — Faz 02)

```text
+-----------------------------------------------------------------------------------+
| [Kalkan İkonu] CyroWall   | Durum: [● Sağlıklı]  Mod: [ALERT_ONLY]  [Yenile ↻]    |
+--------------------+--------------------------------------------------------------+
| GEZİNTİ (Klavye)   | [Kritik / Bayat Veri / Bağlantı Yok Uyarı Şeridi - koşullu]  |
| ------------------ | ------------------------------------------------------------ |
| 1. Özet (Ctrl+1)   |                                                              |
| 2. Uyarılar (C+2)  |                   AKTİF EKRAN İÇERİĞİ                      |
| 3. Koruma (Ctrl+3) |                                                              |
| 4. Olaylar (C+4)   |                                                              |
| 5. Tanılama (C+5)  |                                                              |
| ------------------ | ------------------------------------------------------------ |
| Soket: Bağlı / Yok |                                                              |
| Son güncelleme:    |                                                              |
| 18:10:05           |                                                              |
+--------------------+--------------------------------------------------------------+
| Alt durum çubuğu: Ayrıcalıksız istemci • Kapatmak daemon korumasını etkilemez     |
+-----------------------------------------------------------------------------------+
```

### 5.2 Ekran 1 — Dashboard / Özet (Faz 03)

```text
+-----------------------------------------------------------------------------------+
| ÖZET                                                           [Durumu Yenile]    |
+-----------------------------------------------------------------------------------+
| +-------------------+ +-------------------+ +-------------------+ +-------------+ |
| | KORUMA MODU       | | SERVİS SAĞLIĞI    | | KORUNAN KÖKLER    | | AÇIK ASKIDA | |
| | [İkon] ALERT_ONLY | | [İkon] Sağlıklı   | | 3 klasör          | | 0 süreç     | |
| | (veya Bilinmiyor) | | eBPF: Pasif/Aktif | | Canary: 6 aktif   | | Çözülmemiş:0| |
| +-------------------+ +-------------------+ +-------------------+ +-------------+ |
|                                                                                   |
| [Hızlı Durum Özeti]                                                               |
| • Düşen olaylar: 0 (kernel_overflow: 0, userspace_drop: 0, timeout: 0)            |
| • Bildirim ajanı (cyrowall-agent): Bağlı / Bağlı değil                            |
| • Bozulma nedenleri (degraded_reasons): Yok (veya madde listesi, PlainText)       |
|                                                                                   |
| [Son Redakte Uyarılar — en fazla 5 öğe]                       [Tümünü Gör ->]     |
| +------------+------------------+------------+----------+----------+------------+ |
| | Zaman      | Süreç (sanitized)| Risk/Eylem | Kök      | Dosya #  | Durum      | |
| +------------+------------------+------------+----------+----------+------------+ |
+-----------------------------------------------------------------------------------+
```

- **Veri kaynakları:** `get_status` (`mode`, `health`, `protected_roots_count`, `protected_root_labels`, `active_canaries_count`, `open_suspended_count`, `unresolved_incidents_count`, `dropped_events_total`, `kernel_overflow_total`, `userspace_dropped_total`, `permission_timeouts_total`, `ebpf_active`, `privilege_degraded`, `restart_recovery_pending`, `agent_connected`, `degraded_reasons`) + `list_redacted_incidents(limit=5, open_only=false)`.

### 5.3 Ekran 2 — Uyarılar ve Askıya Alınan Süreçler (Faz 04)

```text
+-----------------------------------------------------------------------------------+
| UYARILAR VE ASKIYA ALINAN SÜREÇLER        [Filtre: Tümü | Yalnızca Açık Askıda]   |
+-----------------------------------------------------------------------------------+
| +--------------------------------------+ +--------------------------------------+ |
| | OLAY LİSTESİ (QAbstractTableModel)   | | SEÇİLİ OLAY DETAYI (Redakte)         | |
| | [Zaman | Süreç | Kök | Güven | Durum]| | Olay ID: inc-...                     | |
| | > 18:04 | tar   | docs | High | ASK. | | Süreç: tar (exe_basename: tar)       | |
| |   17:58 | py    | work | Med  | UYAR | | Risk: 82 (HIGH) • Güven: High        | |
| |                                      | | Durdurma sahipliği: CyroWallOwned    | |
| |                                      | | Etkilenen dosya sayısı: 14           | |
| |                                      | | Kaçış (self-SIGCONT) sayacı: 0       | |
| |                                      | | Nedenler (PlainText liste):          | |
| |                                      | |  - high_rename_burst                 | |
| |                                      | |  - canary_touched                    | |
| |                                      | | Atıf kanıtları (PlainText liste):    | |
| |                                      | |  - pidfd_verified                    | |
| |                                      | |--------------------------------------| |
| |                                      | | [Süreci Devam Ettir (polkit + Onay)] | |
| |                                      | | [Yanlış Pozitif Bildir (polkit)]     | |
| +--------------------------------------+ +--------------------------------------+ |
+-----------------------------------------------------------------------------------+
```

- **Veri kaynakları:** `list_redacted_incidents(limit=16, open_only)` + `get_redacted_incident(incident_id)`.
- **Kritik eylem korumaları:**
  - **"Süreci Devam Ettir":** Yalnızca `is_open_suspended == true` ise etkin; açık onay diyaloğunda `incident_id`, `process_comm_sanitized`, `exe_basename`, `stop_ownership` ve `confidence` gösterilir. `stop_ownership` belirsizse (`Ambiguous` / ön-durdurma tespiti) ikinci açık onay kutusu (`confirm_ambiguous=true`) zorunlu olur. Backend `IpcResponse::Ack` dönene kadar durum güncellenmez; ardından `get_status` + `list_redacted_incidents` yeniden sorgulanır.
  - **"Yanlış Pozitif Bildir":** Opsiyonel `<= 256 B` not alanı (kontrol karakteri arındırılmış), `report_false_positive` ile `polkit` onayına gönderilir.

### 5.4 Ekran 3 — Koruma ve Ayarlar (Faz 05)

```text
+-----------------------------------------------------------------------------------+
| KORUMA VE AYARLAR                                                                 |
+-----------------------------------------------------------------------------------+
| [1. Çalışma Modu (polkit: org.cyrowall.change-mode)]                              |
|  ( ) OFF         — İzleme ve müdahale kapalı (açık askıdakileri devam ettirmez)   |
|  ( ) OBSERVE     — Yalnızca pasif gözlem                                          |
|  (•) ALERT_ONLY  — Varsayılan: tespit + bildirim, süreç durdurma yok              |
|  ( ) SUSPEND     — Yüksek riskte süreci askıya al (boş olmayan kapsam gerekir)    |
|  [ ] SUSPEND riskini ve yanlış pozitif olasılığını anladım (yalnız SUSPEND için)  |
|                                                         [Modu Uygula (polkit)]    |
|                                                                                   |
| [2. Korunan Klasörler (polkit: org.cyrowall.manage-scope)]                        |
|  +---------------------------+----------------------------------------+---------+ |
|  | Kök Etiketi (daemon)      | Durum                                  | İşlem   | |
|  | documents                 | Aktif                                  | Kaldır  | |
|  +---------------------------+----------------------------------------+---------+ |
|  [+ Klasör Ekle (polkit)]  (Etiket <=64 B + yerel dizin seçici; `/` engelli)      |
|                                                                                   |
| [3. Gelişmiş / CLI Kapsamı (Salt-Okunur Bilgi)]                                   |
|  • Allowlist & Canary yönetimi: Mevcut IPC v1 kapsamı dışında; güvenli CLI        |
|    komutları (`cyrowallctl allowlist list`, `cyrowallctl canary status`)          |
|    rehberi gösterilir (Faz 05'te gerekirse geriye uyumlu IPC uzantısı açılır).    |
+-----------------------------------------------------------------------------------+
```

### 5.5 Ekran 4 — Olaylar ve Kurtarma (Faz 06)

```text
+-----------------------------------------------------------------------------------+
| OLAYLAR VE KURTARMA                                                               |
+-----------------------------------------------------------------------------------+
| [Filtreler: Durum | Güven | Kök Etiketi | Yerel Metin Arama (PlainText)]          |
| +-------------------------------------------------------------------------------+ |
| | Sanallaştırılmış Olay Tablosu (QAbstractTableModel, IPC v1 sayfa tavanı <=16) | |
| +-------------------------------------------------------------------------------+ |
|                                                                                   |
| [Kurtarma ve Raporlama Rehberi]                                                   |
| • Daemon yeniden başlama kurtarması: `restart_recovery_pending` bayrağı görünür.  |
| • Daemon kapalıyken acil kurtarma (root CLI):                                     |
|     `sudo cyrowallctl emergency-status`                                           |
|     `sudo cyrowallctl emergency-resume --incident-id <id> --confirm`              |
| • Btrfs snapshot inceleme / geri yükleme planı & redakte rapor:                   |
|     `cyrowallctl snapshot status` / `cyrowallctl export-report`                   |
|   (GUI shell komutu çalıştırmaz; yalnızca salt-metin komut kopyalama ve durum     |
|    rehberi sunar. Faz 06'da gerekirse geriye uyumlu salt-okunur IPC önerilir.)    |
+-----------------------------------------------------------------------------------+
```

### 5.6 Ekran 5 — Bağlantı ve Tanılama (Faz 02 / 06)

- Gösterilen alanlar: Soket yolu (`/run/cyrowall/cyrowalld.sock`), bağlantı durumu, protokol sürümü (`v1`), son başarılı senkronizasyon zamanı, son hata kodu (`CYROWALL-E*` veya taşıma hatası), `cyrowall-agent` bağlantı durumu, `privilege_degraded` ve `degraded_reasons`, manuel **"Bağlantıyı Test Et / Yenile"** düğmesi.

---

## 6. Erişilebilirlik, Klavye ve Performans Gereksinimleri

- **Renk tek başına yeterli değildir:** Her durum rozeti hem metin etiketi hem belirgin sembol/ikon taşır (ör. `[✓ Sağlıklı]`, `[⚠ Bozulmuş]`, `[✕ Bağlantı yok]`, `[⏸ Askıda]`).
- **Klavye ve odak görünürlüğü:** Tüm gezinti öğeleri (`Ctrl+1..5`), tablo satırları, onay diyalogları (`Tab` / `Shift+Tab`, `Enter`, `Esc`) klavye ile tam erişilebilir olacak; varsayılan odak halkası bastırılmayacak.
- **HiDPI ve ölçeklenebilir pencere:** Qt 6 yerleşik HiDPI ölçeklemesi (`QT_ENABLE_HIGHDPI_SCALING` varsayılan aktif), minimum pencere boyutu `900×600`, esnek `QLayout` yerleşimi; sabit piksel kırpma yok.
- **Büyük listeler:** Tüm olay/uyarı listeleri `QAbstractTableModel` + `QTableView` sanallaştırması ile kurulur; IPC v1 `<= 16` sınırına saygı gösterir, gereksiz animasyon veya grafik kütüphanesi eklenmez.
