# CyroWall — Btrfs Snapshot ve Rehberli Kurtarma Kılavuzu

**Faz:** 09 — Snapshot ve kurtarma desteği  
**Tarih:** 2026-12-16  
**İlgili karar ve belgeler:** [ADR-006](./adr/ADR-006-btrfs-snapshot-kapsami-ve-restore-ux.md) · [SUPPORT_MATRIX.md](./SUPPORT_MATRIX.md) · [DATA_HANDLING.md](./DATA_HANDLING.md) · [ERROR_CATALOG.md](./ERROR_CATALOG.md) · [BENCHMARK_REPORT.md](./BENCHMARK_REPORT.md)

> [!CAUTION]
> **Btrfs snapshot YEDEK DEĞİLDİR (`README.md` §2, §4).**  
> Btrfs snapshot'ları canlı verilerle **aynı depolama havuzunu (storage pool), aynı dosya sistemini ve aynı fiziksel diski/medyayı** paylaşır. Disk arızası, dosya sistemi bozulması, cihaz kaybı veya root yetkisi kazanmış saldırgana karşı koruma sağlamaz ve **sıfır veri kaybı garantisi vermez**. Çevrimdışı / harici 3-2-1 yedekleme stratejisinin yerine geçmez.

---

## 1. Kapsam, Tespit ve Temiz Fallback

- **Varsayılan olarak kapalıdır:** `[optional_features] btrfs_snapshots = false` ve `[snapshot] acknowledged_not_a_backup = false`. Kullanıcı açıkça etkinleştirip "yedek değildir" onayını vermeden ve hedef subvolume'ları önceden tanımlamadan çalışmaz.
- **Salt-okunur dosya sistemi tespiti:** `cyrowall-platform` `statfs(2)` (`BTRFS_SUPER_MAGIC = 0x9123683E`), `/proc/self/mountinfo` ve subvolume kök inode kontrolü (`ino == 256`, `BTRFS_FIRST_FREE_OBJECTID`) yapar.
- **Desteklenmeyen dosya sistemlerinde temiz düşüş:** `ext4`, `XFS`, `tmpfs`, `NFS/SMB`, `FUSE`, `OverlayFS` veya `btrfs-progs` eksikliğinde (`--features btrfs` kapalıysa dahil) `CYROWALL-E3002` ile görünür fallback raporlanır; ana `fanotify` izleme ve müdahale döngüsü hiçbir kesinti olmadan sürer.

---

## 2. Önceden Yapılandırılmış Subvolume Sınırı ve Nested Subvolume Davranışı

- CyroWall yalnızca `[[snapshot.subvolumes]]` altında **önceden yapılandırılmış** Btrfs subvolume köklerini hedefler; rastgele dizinler veya sistem dizinleri (`/`, `/etc`, `/usr`, `/var`, `/proc`, `/sys`, `/dev`, `/boot`) reddedilir.
- **Nested (iç içe) subvolume sınırı (`SR-FS-03`):**
  - Btrfs tasarımı gereği bir üst subvolume'un snapshot'ı alındığında **iç içe subvolume'lar snapshot'a DAHİL EDİLMEZ**; snapshot içinde yalnızca **boş bir dizin (stub)** olarak görünürler (ör. `~/.local/share/containers`, VM disk subvolume'ları).
  - CyroWall hem yapılandırılmış (`known_nested_subvolumes`) hem salt-okunur taramayla (`ino == 256` + `btrfs subvolume list -o`) tespit edilen iç içe subvolume'ları katalogda saklar ve CLI/kurtarma planında açık uyarı (`NESTED_SUBVOLUME_WARNING`) gösterir.
  - İç içe subvolume'ların korunması isteniyorsa her biri ayrıca subvolume olarak yapılandırılmalı veya harici yedeklenmelidir.

---

## 3. Root-Only Hedef İzolasyonu (`SR-STORE-01`)

- Yönetilen snapshot hedefi (`snapshot_root`, varsayılan `/var/lib/cyrowall/snapshots`) ve katalog deposu (`snapshot_catalog.json`, `<= 1 MiB`) kullanıcıların yazabileceği dizinlerden (`/home/*` ve `protected_roots`) kesinlikle ayrılır.
- Her oluşturma, budama ve inceleme öncesinde:
  - Hedef dizinin symlink olmadığı (`symlink_metadata` / `O_NOFOLLOW`),
  - İzinlerinin grup/diğer erişimine kapalı olduğu (`0700`, `mode & 0o077 == 0`),
  - Ayrıcalıklı üretim modunda sahibinin `root` (`uid == 0`) olduğu doğrulanır.
- Tüm snapshot'lar yalnızca salt-okunur (`btrfs subvolume snapshot -r`) alınır ve `btrfs property get -ts <path> ro` çıktısı `ro=true` olarak doğrulanmadan kataloğa işlenmez.

---

## 4. Periyodik vs Olay Sonrası Snapshot ve Zaman Çizelgesi Korelasyonu

| Özellik | Periyodik Saldırı Öncesi (`PeriodicPreAttack`) | Olay Sonrası Tanı (`PostIncidentDiagnostic`) |
|---|---|---|
| **Varsayılan durum** | Subvolume etkinse açık (`periodic_enabled = true`) | **Kapalı (`post_incident_enabled = false`)** |
| **Ne zaman alınır?** | Yalnızca sağlıklı telemetri penceresinde, aktif olay yokken | Yalnızca olay/müdahale sonrası, sıcak yol dışında asenkron |
| **Sağlam kopya varsayımı** | Olay başlangıcı − güvenlik payından (`60 s`) eskiyse **`LikelyPreAttackClean`** | **ASLA sağlam varsayılmaz (`PostIncidentPotentiallyCorrupted`)** |
| **Retention kotası** | Ayrı kova (`max_periodic_snapshots_per_subvolume`, vars. `8`) | Ayrı kova (`max_post_incident_snapshots_per_subvolume`, vars. `4`) |
| **Olay fırtınası koruması** | Olay anında en son sağlam periyodik snapshot otomatik sabitlenir (`pinned_for_incident = true`) | Periyodik saldırı öncesi kopyaları **asla** budayamaz |

### Zaman Çizelgesi Korelasyonu (`cyrowallctl snapshot correlate`)
- Aynı açılış (`boot_id`) içinde NTP/saat sıçramalarına bağışık **monotonik saat** karşılaştırması kullanılır; farklı açılışlar arasında duvar saati kullanılır ve saat sapması uyarısı eklenir.
- Güvenlik sınıflandırması:
  1. **`LikelyPreAttackClean`:** `PeriodicPreAttack` veya `ManualUserRequested`, `CreationHealth::Healthy`, `read_only_verified = true` ve en erken şüpheli olaydan en az `correlation_safety_margin_secs` (varsayılan `60 s`) önce alınmış. *(Yine de tespit öncesi gizli sızma olasılığına karşı salt-okunur inceleme zorunludur.)*
  2. **`UncertainNearIncident`:** Güvenlik payı içinde veya `DegradedOverflow` / `ActiveIncidentPresent` altında alınmış.
  3. **`PostIncidentPotentiallyCorrupted`:** `PostIncidentDiagnostic` veya en erken şüpheli olay anında/sonrasında alınmış. Arayüzde ve CLI'da **bozulmuş/şifrelenmiş/yarım yazılmış veri içerebileceği uyarısı** (`POST_INCIDENT_CORRUPTION_WARNING`) zorunlu gösterilir.

---

## 5. Asenkron Yürütme, Disk Kotası, `ionice` / `IOWeight` ve Hata İzolasyonu

- **Kritik yolu bloke etmez (`SR-DOS-02`):** `AsyncSnapshotWorker` bağımsız arka plan iş parçacığında sabit kapasiteli kuyrukla (`queue_capacity = 4`, tavan `16`) çalışır. `try_enqueue()` kilitlenmesiz O(1) çağrıdır; kuyruk doluysa işi bırakır, sayacı artırır ve alarm üretir — `fanotify` veya `ResponseController` akışını asla bekletmez.
- **Zaman aşımı:** Her snapshot işi `job_timeout_secs` (varsayılan `15 s`, `5..=60 s`) ile sınırlıdır; aşılırsa alt `btrfs` süreci sonlandırılır (`SIGKILL` yalnızca kendi zaman aşımına uğrayan `btrfs` yardımcı sürecine uygulanır, kullanıcı süreçlerine asla).
- **Disk alanı ve kota politikası (`SR-STORE-03`):**
  - `statfs(2)` ile kullanılabilir alan `< min_free_space_percent` (varsayılan `%15`, `10..=50`) **veya** `< min_free_space_mib` (varsayılan `1024 MiB`) ise yeni snapshot **atlanır** (`SkippedDiskSpace`) ve kullanıcıya bildirilir.
  - Global tavan (`max_total_snapshots`, varsayılan `32`, tavan `64`) ve saklama süresi (`retention_days`, varsayılan `7`, `1..=30` gün) otomatik budanır; sabitlenmiş (`pinned_for_incident`) kopyalar silinmez.
  - İsteğe bağlı `btrfs_qgroup_limit_mib` bilgilendirme amaçlıdır; Btrfs qgroup'ların yüksek yazma yükünde çekirdek ek yükü oluşturabileceği bilinerek otomatik `btrfs quota enable` çalıştırılmaz (`ADR-006`).
- **Düşük öncelikli masaüstü G/Ç:** Arka plan snapshot işleri `/usr/bin/ionice -c 3` (Idle; yedek `-c 2 -n 7`) ve önerilen systemd `IOWeight=10` / `Nice=10` ayarlarıyla çalıştırılır.

---

## 6. İki Aşamalı, Geri Dönüş Planlı Rehberli Kurtarma (MVP'de Otomatik Restore YOK)

MVP sürümünde **otomatik dosya geri yazımı kesinlikle devre dışıdır (`MVP_AUTO_RESTORE_DISABLED = true`, `SR-RESP-01`)**. Kurtarma iki zorunlu adımdan oluşur:

### Adım 1 — Zorunlu Salt-Okunur İnceleme
```bash
sudo cyrowallctl snapshot list --config /etc/cyrowall/config.toml
sudo cyrowallctl snapshot correlate --config /etc/cyrowall/config.toml \
  --subvolume Home --incident-id <INCIDENT_ID> --first-suspicious-wall-ms <TS_MS>
sudo cyrowallctl snapshot inspect <SNAPSHOT_ID> --config /etc/cyrowall/config.toml \
  --incident-id <INCIDENT_ID> --first-suspicious-wall-ms <TS_MS>
```
- Snapshot'ın diskte hâlâ salt-okunur (`ro=true`) olduğunu doğrular, sınırlı üst düzey içerik özeti ile iç içe subvolume boş dizinlerini raporlar ve 30 dakika geçerli SHA-256 bağlı `inspection_token` üretir.

### Adım 2 — Onaylı, Geri Dönüş Planlı Kurtarma Planı
```bash
sudo cyrowallctl snapshot restore-plan <SNAPSHOT_ID> --config /etc/cyrowall/config.toml \
  --inspection-token <TOKEN> --inspected-wall-ms <INSPECTED_MS> \
  --inspected-safety clean --strategy selective-copy --confirm
```
- `--confirm` veya geçerli Adım 1 `inspection_token` olmadan plan üretilmez.
- Snapshot `uncertain` veya `post-incident-corrupted` ise ek `--confirm-potentially-corrupted` bayrağı zorunludur.
- İki güvenli manuel strateji üretilir (`auto_restore_executed: false`):
  1. **`selective-copy` (önerilen):** Canlı dosyaların üzerine doğrudan yazmadan izole bir kurtarma geçici dizinine `cp -a --reflink=auto` ile kopyalama; geri dönüş yalnızca geçici dizini silmektir.
  2. **`subvolume-swap` (ileri düzey):** Önce canlı subvolume'un salt-okunur geri dönüş kopyasını alır ve eski subvolume'u `.old-*` adıyla kenara taşır; doğrulanana kadar silmez, tek adımda geri dönüş komutlarını verir.

---

## 7. Tek Kullanımlık Btrfs VM Doğrulaması

Gerçek çekirdek Btrfs loopback disk testleri (nested subvolume, `0700 root:root`, RO yazma reddi, ENOSPC eşiği, `ionice` + `systemd-run IOWeight=10`, rehberli geri yükleme ve rollback) ana makine verilerine dokunmadan tek kullanımlık Fedora VM'de çalıştırılır:

```bash
sudo ./scripts/run_vm_btrfs_tests.sh
```
