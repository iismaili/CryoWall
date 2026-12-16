# CyroWall — Canary Yönetimi Tasarım ve İşletim Belgesi (`docs/CANARY_DESIGN.md`)

**Faz:** 05 — Canary yönetimi  
**İlgili ADR:** [ADR-005](./adr/ADR-005-canary-yerlesimi-ve-izin-modeli.md)  
**İlgili belgeler:** [THREAT_MODEL.md](./THREAT_MODEL.md) (`T-02`, `T-06`, `T-12`) · [SECURITY_REQUIREMENTS.md](./SECURITY_REQUIREMENTS.md) (`SR-CAN-01..03`) · [DATA_HANDLING.md](./DATA_HANDLING.md) · [EVENT_MODEL.md](./EVENT_MODEL.md) · [BENCHMARK_REPORT.md](./BENCHMARK_REPORT.md)

---

## 1. Canary Tehdit Modeli ve Tetikleme Sözleşmesi

| Tehdit / Senaryo | Beklenen CyroWall Davranışı | Karşılık Gelen Kod / Test |
|---|---|---|
| **Canary keşfi ve atlatma (`T-06`, `SR-CAN-01`)** | Sabit küresel ad/imza yok. Her kurulum 256-bit yerel `install_seed` (`/dev/urandom`) ile kök ve yuva bazlı doğal belge adları (`00_notes_<hex>.txt`, `zz_archive_<hex>.pdf` vb.) türetir. | `cyrowall-core/src/canary/templates.rs` |
| **Yetkisiz yazma / yeniden adlandırma / silme** | `Modify`, `CloseWrite`, `MovedFrom`/`MovedTo`, `Delete` ve inode değişimi yüksek ağırlıklı `CanaryAlert` (`high_weight = true`) üretir; `FileEvent.is_canary = true` ve redakte `canary_id` ile işaretlenir. Tek başına kör `SUSPEND` vermez (Faz 06/07 politika + kimlik kapısına girer). | `cyrowall-core/src/canary/mod.rs`, `canary_live_linux.rs` |
| **Meşru okuma: backup, indeksleyici, önizleyici (`SR-CAN-02`)** | Varsayılan `alert_on_read = false`. Kök dizin maskesinde `FAN_ACCESS`/`FAN_OPEN` yoktur; salt okuma olayı `IgnoredReadOnly` sayılır (`0` alarm). `alert_on_read = true` açıldığında yalnızca tekil canary inode'una `FAN_ACCESS` eklenir ve **`high_weight = false`** bilgi uyarısı üretilir. | `cyrowall-platform/src/fanotify/sys.rs`, `canary_live_linux.rs` |
| **CyroWall self-trigger** | CyroWall'un kendi oluşturma, doğrulama, yeniden oluşturma ve kaldırma işlemleri yalnızca doğrulanmış `(pid, start_time_ticks)` eşleşmesiyle bastırılır (`self_events_suppressed`). Aynı PID'de farklı `start_time_ticks` (PID reuse) veya `start_time_ticks = None` **asla** bastırılmaz. | `SelfProcessIdentity::matches`, `canary_lifecycle_tests.rs` |
| **Symlink / üzerine yazma saldırısı (`T-02`)** | `canary_subdir` ve tüm yol bileşenlerinde symlink reddedilir (`CYROWALL-E5003`). Dosya oluşturma `create_new(true)` (`O_CREAT \| O_EXCL`) ile yapılır; var olan dosya asla ezilmez. | `ensure_safe_subdir`, `resolve_no_symlink_child` |
| **Çevrimdışı silme / kurcalama / daemon çökmesi (`SR-CAN-03`)** | Başlangıç uzlaştırması (`reconcile_on_startup`) yarım `.tmp` kayıtlarını temizler, her aktif canary için `(dev, ino)`, `file_handle` (varsa), boyut ve sınırlı SHA-256 bütünlüğünü doğrular; eksik/bozuk kayıtları görünür bulgu olarak raporlar. | `CanaryRegistryStore`, `reconcile_on_startup` |
| **Bildirim/yenileme seli (`T-12`)** | Yetkisiz silme sonrası güvenli yeniden oluşturma slot bazlı `recreate_cooldown_secs` (`10..=3600 s`, varsayılan `60 s`) ile hız sınırlıdır. | `recreate_if_allowed` |

---

## 2. Sahte Belge (Decoy) Tasarımı ve PII / Sır Garantisi

- **Sınırlı sayı ve boyut:**
  - `canaries_per_root`: `1..=4` (varsayılan `2`).
  - `max_total_canaries`: `1..=64` (varsayılan `32`).
  - `canary_size_bytes`: `512 B..=16 KiB` (varsayılan `2048 B`).
  - Metadata deposu (`/var/lib/cyrowall/canary/canary_registry.json`): atomik `0600` yazım, hard tavan `1 MiB` (`DATA_HANDLING.md` §4).
- **Belge biçimleri:** Gerçekçi, geçerli üstbilgili ancak tamamen sentetik üç yürütülemez belge türü:
  - `PlainText` (`.txt`): sentetik arşiv notu (`example.invalid`).
  - `Csv` (`.csv`): sentetik katalog tablosu (`catalog.example.invalid`).
  - `MinimalPdf` (`.pdf`): geçerli `%PDF-1.4` + `xref` + `%%EOF` yapısına sahip minimal PDF belgesi.
- **Sıfır kişisel veri ve sır garantisi:** `validate_synthetic_content()` üretilen her bayt dizisini diske yazmadan önce doğrular:
  - Yürütülebilir sihirli baytlar (`\x7fELF`, `#!`, `MZ`) yasaktır.
  - Sır/anahtar kalıpları (`Bearer `, `-----BEGIN`, `password=`, `secret=`, `api_key=`, `ghp_`, `AKIA`, `sk-`) yasaktır.
  - Gerçek e-posta sağlayıcıları (`@gmail.`, `@outlook.`, `@yahoo.`, `@proton.` vb.) yerine yalnızca RFC 2606 ayrılmış `.invalid` alanı kullanılır.
  - Kendini ifşa eden belirteçler (`cyrowall_canary`, `honeypot`, `do_not_touch`) yasaktır.

---

## 3. Yerleşim Stratejisi, Dizin Gezinme Sırası ve Araç Etkileşimi

### 3.1 Kullanıcı Seçimi ve Olasılıksal Dizin Konumlandırması
- Canary dosyaları yalnızca kullanıcının seçtiği `protected_roots` içine yerleştirilir. Kullanıcı isterse kök yapılandırmasında göreli bir `canary_subdir` (ör. `canary_subdir = "archive_refs"`) belirleyebilir.
- Varsayılan 2 yuva, alfabetik/ters alfabetik dizin taramalarında erken temas olasılığını artırmak için dizin başı (`00_`/`01_`/`02_`/`aa_`) ve dizin sonu (`zz_`/`zy_`/`z9_`/`z8_`) adlandırması kullanır.
- **Açık sınır (garanti değildir):** Fidye yazılımları dizinleri inode sırasıyla (`readdir`), rastgele sırayla, dosya boyutu/son değişiklik tarihine göre veya belirli uzantıları filtreleyerek tarayabilir. Bu nedenle erken/geç yerleşim yalnızca **olasılık artırıcıdır**; CyroWall tespit için tek başına canary'e güvenmez (Faz 06 çoklu davranış motoruyla birleşir).

### 3.2 Backup, Sync ve Masaüstü İndeksleyici Etkileşimi
- **İndeksleyiciler (`baloo`, `tracker-miner-fs`, Dolphin önizleyici):** Salt-okuma erişimleri `alert_on_read = false` altında `0` alarm üretir; `0644` izinleri `EACCES` gürültüsü yaratmaz.
- **Yedekleme ve senkronizasyon (`rsync`, `borg`, `restic`, `rclone`, `Syncthing`, `Nextcloud`):**
  - Sağlam canary dosyaları oluşturulduktan sonra **kararlı durumda hiç yeniden yazılmaz** (`steady_state_bytes_written = 0 B`). Bu nedenle periyodik yedek/sync artımlı transfer gürültüsü `0` bayttır.
  - CyroWall kullanıcı kök dizinine `CACHEDIR.TAG` veya `.nomedia` **bırakmaz**; aksi hâlde kullanıcının gerçek belgeleri yedeklerden veya aramalardan yanlışlıkla dışlanabilir.
  - Yedekleme aracının canary'leri tamamen atlamasını isteyen kullanıcılar, ilgili kök için isteğe bağlı bir `canary_subdir` tanımlayıp yalnızca o alt dizini kendi yedekleme aracının hariç tutma listesine ekleyebilir.

---

## 4. Çok Etkenli Dosya Kimliği ve Sıcak Yol Eşleştirme

Canary takibi yalnızca dosya adına güvenmez. Her `CanaryRecord` şunları saklar:
1. `device_id` (`st_dev`) + `inode` (`st_ino`) — dosya yeniden adlandırılsa bile eşleşir.
2. `file_handle` (`mount_id`, `handle_type`, `handle_hex`, 64-bit `fingerprint`) — Linux `name_to_handle_at(2)` ile yakalanır (`LinuxFileIdentityProbe`); desteklemeyen çekirdek/seccomp/dosya sistemlerinde `(device_id, inode)` + `SHA-256` fallback'ine sorunsuz düşer.
3. `size_bytes` + `sha256_hex` (sıfır bağımlılıklı FIPS 180-4 SHA-256, `<= 16 KiB` sınırlı okuma).
4. `canary_id` (`cnr-<16 hex>`) — genel loglarda ve bildirimlerde tam yol yerine kullanılan redakte kimlik (`DATA_HANDLING.md` §2).

Sıcak yolda (`LinuxFanotifyObserver`) en fazla `64` girdili `CanaryLookupIndex` O(1) arama yapar (`p95 <= 259 ns`).

---

## 5. Devre Dışı Bırakma, Kaldırma ve Uzlaştırma Akışı

### 5.1 Canary Özelliğini Devre Dışı Bırakma
Yapılandırma dosyasında:
```toml
[canary]
enabled = false
```
ayarlandığında yeni canary oluşturulmaz ve canary olay değerlendirmesi pasifleşir. Mevcut canary dosyalarının diskten kaldırılması ayrıca kullanıcı onaylı `remove` komutuyla yapılır.

### 5.2 Güvenli Kaldırma (`cyrowallctl canary remove`)
```bash
# 1. Mevcut redakte durumu incele (tam yol veya tohum gösterilmez)
cyrowallctl canary status --config /etc/cyrowall/cyrowall.toml

# 2. Yalnızca doğrulanmış CyroWall canary dosyalarını kaldır (--confirm zorunlu)
cyrowallctl canary remove --config /etc/cyrowall/cyrowall.toml --confirm

# (İsteğe bağlı) Yalnızca tek bir korunan kökteki canary'leri kaldır
cyrowallctl canary remove --config /etc/cyrowall/cyrowall.toml --root Documents --confirm
```
**Kullanıcı verisi koruma kuralı:** `remove` her dosya için silmeden önce (a) yol boyunca symlink olmadığını, (b) canlı `(device_id, inode)` eşleştiğini ve (c) canlı SHA-256 özetinin CyroWall kaydıyla bire bir aynı olduğunu doğrular. Uyuşmayan bir dosya (ör. kullanıcı aynı ada kendi dosyasını koyduysa) **asla silinmez** (`skipped_unverified` olarak raporlanır).

### 5.3 Çökme / Yeniden Başlatma Sonrası Uzlaştırma
```bash
cyrowallctl canary reconcile --config /etc/cyrowall/cyrowall.toml
```
- Yarım kalmış `canary_registry.json.tmp` dosyasını güvenli biçimde temizler, önceki geçerli atomik kaydı korur.
- Sağlam canary'lerde diske `0` bayt yazar; kayıp/kurcalanmış canary'leri `UnexpectedMissing` / `IntegrityViolation` olarak raporlar.
- Bozuk kayıt dosyasında sessizce devam etmez; `CYROWALL-E5003` (`CanaryLifecycleFailure`) döndürür.
