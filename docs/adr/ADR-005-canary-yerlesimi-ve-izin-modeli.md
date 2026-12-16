# ADR-005 — Canary Yerleşimi, Adlandırma, İzin Modeli ve Yaşam Döngüsü

**Durum:** Önerildi (Faz 05 uygulandı ve izole sandbox + canlı Linux `fanotify` testleriyle doğrulandı; kullanıcı onayı bekliyor)  
**Tarih:** 2026-12-15  
**İlgili gereksinimler:** `SR-CAN-01..03`, `SR-FS-02`, `DH-01..04`, `T-02`, `T-06`, `T-12`  
**İlgili tasarım belgesi:** [CANARY_DESIGN.md](../CANARY_DESIGN.md)

---

## 1. Bağlam

CyroWall, korunan kullanıcı dizinlerindeki toplu dosya değişikliklerini erken yakalamak için kontrollü sahte belge (*canary/decoy*) dosyaları kullanır. Yanlış tasarlanmış bir canary mekanizması dört temel risk üretir:

1. **Canary keşfi/atlatma (`T-06`):** Sabit veya küresel bir dosya adı (ör. `.cyrowall_canary`, `DO_NOT_TOUCH.txt`) fidye yazılımlarının canary'i kolayca atlamasına yol açar.
2. **Yanlış pozitif seli (`T-06`, `T-12`):** Masaüstü indeksleyiciler (`baloo`, `tracker-miner-fs`), yedekleme araçları (`rsync`, `borg`, `restic`), bulut/senkronizasyon istemcileri (`Syncthing`, `Nextcloud`) ve dosya yöneticisi önizleyicileri (Dolphin) dizindeki tüm dosyaları düzenli olarak `stat`/`open`/`read` eder. Ayrıca CyroWall'un kendi canary oluşturma/doğrulama/kaldırma işlemleri kendini tetikleyebilir (*self-trigger*).
3. **Symlink ve veri kaybı riski (`T-02`):** Kullanıcı yazabilir dizinlerde symlink/rename yarışı, ayrıcalıklı daemon'ı keyfi bir dosyaya yazmaya veya kaldırma sırasında gerçek bir kullanıcı dosyasını silmeye zorlayabilir.
4. **Disk, G/Ç ve senkronizasyon gürültüsü:** Sık yenilenen veya büyük canary dosyaları disk/indeksleme yükü ve sürekli yedek/sync trafiği oluşturur.

---

## 2. Alınan Kararlar

### 2.1 Öngörülemez Adlandırma ve Olasılıksal Dizin Yerleşimi (`SR-CAN-01`)
- Küresel sabit canary adı veya imza **kullanılmaz**.
- Her kurulumda root-only depoda saklanan 256-bit yerel `install_seed` (`/dev/urandom`) ile `(install_seed, root_label, slot, generation)` girdisinden SHA-256 tabanlı benzersiz `canary_id` (`cnr-<16 hex>`) ve dikkat çekmeyen belge adı türetilir (`.txt`, `.csv`, `.pdf`).
- Varsayılan `canaries_per_root = 2` (`1..=4`, küresel tavan `max_total_canaries <= 64`, dosya boyutu `512 B..=16 KiB`, varsayılan `2048 B`) ile her korunan kökte bir **dizin başı** (`00_`/`01_`/`02_`/`aa_`) ve bir **dizin sonu** (`zz_`/`zy_`/`z9_`/`z8_`) konumu seçilir.
- Bu yerleşim artan/azalan alfabetik dizin gezinmesi yapan fidye yazılımlarında erken temas olasılığını artıran **olasılıksal bir sezgiseldir; kesin tespit garantisi olarak sunulmaz.**

### 2.2 Kullanıcı Kontrollü Konum ve Dosya/Metadata İzin Modeli
- Canary dosyaları **yalnızca** kullanıcının açıkça seçtiği `protected_roots` içine (isteğe bağlı olarak kullanıcı seçimi göreli `canary_subdir` altına) yerleştirilir (`README.md` §4 #1).
- **Canary dosya izinleri (`0644`, hedef `owner_uid`):** Normal kullanıcı belgeleriyle aynı okuma/yazma yapısındadır. Böylece meşru yedekleme/indeksleme araçları `EACCES` hatası almaz ve kullanıcı yetkisindeki fidye yazılımı dosyaya temas edebilir.
- **Canary metadata deposu (`/var/lib/cyrowall/canary/`, `root:root` `0700`/`0600`, `< 1 MiB`):** Tüm canary yolları, `(device_id, inode)`, `mount_id`/`file_handle`, `sha256_hex` ve `install_seed` yalnızca root-only atomik JSON deposunda saklanır (`ADR-003`, `DATA_HANDLING.md` §2). Aynı-UID saldırgan canary listesini veya tohumu okuyamaz.
- **Symlink ve üzerine yazma koruması (`T-02`):** Oluşturma `O_CREAT | O_EXCL` (`create_new(true)`) ile yapılır; yol bileşenlerindeki her symlink reddedilir (`CYROWALL-E5003`), mevcut kullanıcı dosyası asla üzerine yazılmaz.

### 2.3 Çok Etkenli Kimlik ve Tetikleme Kuralı (`SR-CAN-02`, `SR-CAN-03`)
- Eşleştirme yalnızca dosya adına dayanmaz: öncelikle `(device_id, inode)` ve desteklenen dosya sistemlerinde çekirdek `name_to_handle_at(2)` (`mount_id`, `file_handle`, FNV-1a `fingerprint`), ardından `(root_label, relative_path)` + canlı `symlink_metadata` inode uyuşmazlık denetimi kullanılır.
- **Yüksek ağırlıklı canary sinyali:** Yalnızca `Modify`, `CloseWrite`, `MovedFrom`/`MovedTo` (rename), `Delete` ve inode değiştirme/bütünlük ihlali olaylarında üretilir (`high_weight = true`). Tek başına kör `SUSPEND` yerine Faz 06/07 kimlik ve politika doğrulamasına girdi olur.
- **Salt-okuma (`ReadAccess`):** Varsayılan `alert_on_read = false` (`SR-CAN-02`). Kök dizinlere asla `FAN_ACCESS` eklenmez; yalnızca kullanıcı açıkça `alert_on_read = true` açarsa tekil canary inode'larına hedefli `FAN_ACCESS` işareti eklenir ve `high_weight = false` düşük öncelikli bilgi uyarısı üretir (asla `SUSPEND` tetiklemez).

### 2.4 Self-Trigger Bastırma, Kararlı Durumda Sıfır Yenileme Gürültüsü ve Güvenli Kaldırma
- **Self-trigger önleme:** CyroWall'un kendi olayları yalnızca doğrulanmış `(pid, start_time_ticks)` eşleşmesiyle bastırılır ve `self_events_suppressed` sayacında görünür tutulur. PID reuse veya doğrulanmamış süreç (`start_time_ticks = None`) asla bastırılmaz.
- **Sıfır kararlı durum gürültüsü:** Sağlam canary dosyaları yeniden yazılmaz/döndürülmez (`steady_state_bytes_written = 0`); yedekleme/senkronizasyon araçlarında periyodik değişiklik gürültüsü üretmez. Yetkisiz silme/değiştirmede yeniden oluşturma bekleme süresiyle (`recreate_cooldown_secs`, varsayılan `60 s`) hız sınırlıdır.
- **Doğrulanmış kaldırma:** `cyrowallctl canary remove --confirm` veya devre dışı bırakma akışı, bir dosyayı silmeden önce `(device_id, inode)` **ve** SHA-256 özetini canlı doğrular; uyuşmayan dosya (kullanıcı verisi olabileceği için) kesinlikle silinmez.

---

## 3. Sonuçlar ve Kalan Riskler
- **Olumlu:** Sıfır dış bağımlılık, sıfır dosya içeriği loglama, backup/indexer/desktop iş yüklerinde `0` yanlış pozitif, sıcak yolda `< 265 ns` p99 canary arama maliyeti.
- **Kalan riskler:**
  - Inode/rastgele sırada tarama yapan veya yalnızca büyük/eski kullanıcı dosyalarını seçen gelişmiş fidye yazılımları canary'i geç veya hiç dokunmadan atlayabilir; bu nedenle canary tek tespit katmanı değildir (Faz 06 çoklu davranış analizi zorunludur).
  - `seccomp` veya desteklemeyen dosya sistemlerinde `name_to_handle_at(2)` (`ENOSYS`/`EOPNOTSUPP`) devre dışı kalabilir; bu durumda `(device_id, inode)` + `SHA-256` fallback'i güvenle çalışır ve VM doğrulaması `btrfs`/`ext4` üzerinde tamamlanır.
