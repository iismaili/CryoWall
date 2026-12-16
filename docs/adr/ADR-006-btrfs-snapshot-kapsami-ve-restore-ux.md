# ADR-006 — Opsiyonel Btrfs Snapshot Kapsamı, İzolasyon, Zaman Çizelgesi Korelasyonu ve Rehberli Restore UX

- **Durum:** Önerildi (Faz 09 uygulandı ve sandbox testleri/benchmark'larıyla doğrulandı; tek kullanımlık VM loopback Btrfs koşusu ve kullanıcı onayı bekliyor)
- **Tarih:** 2026-12-16
- **İlgili gereksinimler:** `SR-FS-03`, `SR-RESP-01`, `SR-STORE-01`, `SR-STORE-03`, `SR-DOS-02`, `DH-01..05`
- **İlgili belgeler:** [SNAPSHOT_AND_RECOVERY.md](../SNAPSHOT_AND_RECOVERY.md) · [SUPPORT_MATRIX.md](../SUPPORT_MATRIX.md) · [DATA_HANDLING.md](../DATA_HANDLING.md) · [BENCHMARK_REPORT.md](../BENCHMARK_REPORT.md)

---

## 1. Bağlam

Fedora Workstation varsayılan olarak Btrfs kullanır. Yerel Btrfs salt-okunur snapshot'ları fidye yazılımı saldırısı sonrası hızlı geri dönüş için ek bir katman sunabilir; ancak yanlış tasarlandığında dört kritik risk doğurur:

1. **Yanlış güvenlik algısı:** Snapshot'ın harici yedekle eşdeğer veya "sıfır veri kaybı" garantisi gibi sunulması; oysa aynı disk/depolama havuzu arızasına ve root yetkisi kazanmış saldırgana açıktır.
2. **Bozulmuş olay-anı kopyası:** Saldırı tespit edildikten sonra alınan snapshot'ın şifrelenmiş/yarım yazılmış veriyi içermesi ve kullanıcının bunu sağlam kopya sanarak geri yüklemesi.
3. **Kapsam ve depolama riskleri:** Nested (iç içe) subvolume'ların Btrfs snapshot'ına dahil olmaması (`SR-FS-03`), olay fırtınasının temiz periyodik snapshot'ları budaması (`T-13`), disk dolması (`ENOSPC`) ve yüksek G/Ç yükünün kritik koruma yolunu veya masaüstünü dondurması.
4. **Yıkıcı otomatik geri yükleme:** Otomatik restore'un meşru yeni kullanıcı dosyalarını ezmesi veya hatalı kopyayı geri dönüşsüz biçimde canlı dizine yazması.

---

## 2. Alınan Kararlar

### 2.1 Açık Opt-In, "Yedek Değildir" Onayı ve Yalnızca Önceden Yapılandırılmış Subvolume'lar
- `[optional_features] btrfs_snapshots = false` varsayılanıdır. Etkinleştirmek için hem `[snapshot] acknowledged_not_a_backup = true` hem de en az bir açık `[[snapshot.subvolumes]]` kaydı zorunludur.
- Yalnızca `statfs(2)` ile `BTRFS_SUPER_MAGIC` ve `ino == 256` olarak doğrulanan subvolume kökleri hedeflenir. `ext4`, `XFS`, `tmpfs`, `NFS/SMB`, `FUSE` veya `btrfs-progs` eksikliğinde `CYROWALL-E3002` ile sessiz olmayan temiz fallback uygulanır.

### 2.2 Root-Only Hedef İzolasyonu (`SR-STORE-01`) ve Nested Subvolume Şeffaflığı (`SR-FS-03`)
- Snapshot hedefi (`/var/lib/cyrowall/snapshots`) kullanıcıların yazabileceği dizinlerden (`/home/*`, `protected_roots`, snapshotted subvolume içi) kesinlikle ayrıdır ve her işlem öncesinde `0700 root:root` + symlink yokluğu doğrulanır.
- Tüm snapshot'lar salt-okunur (`-r`) oluşturulur ve `ro=true` doğrulanmazsa anında silinip hata raporlanır.
- Nested subvolume'lar yapılandırma + salt-okunur `ino == 256` / `btrfs subvolume list -o` taramasıyla kataloglanır; kullanıcıya boş dizin (stub) uyarısı verilir.

### 2.3 Periyodik vs Olay Sonrası Ayrımı, Ayrı Kotalar ve Zaman Çizelgesi Korelasyonu
- `SnapshotKind::PeriodicPreAttack` (varsayılan açık) ile `SnapshotKind::PostIncidentDiagnostic` (varsayılan **kapalı**) birbirinden kesin olarak ayrılır.
- Retention planlayıcı (`plan_retention_prune`) iki türü ayrı kota kovalarında tutar ve olay sonrası snapshot alımında en son sağlam periyodik kopyayı `pinned_for_incident = true` ile sabitler; böylece bir olay fırtınası temiz saldırı öncesi snapshot'ları **asla** budayamaz.
- `correlate_snapshots_for_incident` aynı açılışta monotonik saat, farklı açılışta duvar saati + güvenlik payı (`60 s`) kullanır. `PostIncidentDiagnostic` veya `DegradedOverflow` altında alınmış kopyalar asla `LikelyPreAttackClean` olarak önerilmez ve zorunlu bozulma uyarısı taşır.

### 2.4 Asenkron, Zaman Aşımlı, Düşük Öncelikli İşçi (`SR-DOS-02`, `SR-STORE-03`)
- `AsyncSnapshotWorker` ayrı iş parçacığında sabit kuyrukla (`queue_capacity = 4`) çalışır; sıcak yol/müdahale akışından `try_enqueue()` kilitlenmesiz O(1) çağrıdır.
- Her iş öncesinde `min_free_space_percent` (`%15`) ve `min_free_space_mib` (`1024 MiB`) kontrolü yapılır; eşik altındaysa atlanır ve görünür uyarı verilir.
- Harici `/usr/bin/ionice -c 3` (Idle; yedek `-c 2 -n 7`) + önerilen systemd `IOWeight=10` ve sert `job_timeout_secs` (`15 s`) uygulanır; shell (`sh -c`) kesinlikle kullanılmaz.
- Btrfs `qgroup` otomatik etkinleştirilmez (yüksek yazma yükünde çekirdek ek yükü nedeniyle); `btrfs_qgroup_limit_mib` isteğe bağlı bilgilendirme alanıdır.

### 2.5 İki Aşamalı, Geri Dönüş Planlı Rehberli Restore UX (Otomatik Restore YOK)
- MVP'de otomatik restore kesinlikle kapalıdır (`MVP_AUTO_RESTORE_DISABLED = true`).
- **Adım 1 (`cyrowallctl snapshot inspect`):** Salt-okunur bütünlüğü ve olay zaman çizelgesi güvenliğini doğrular, bounded içerik/nested-stub özeti sunar ve 30 dk geçerli SHA-256 `inspection_token` üretir.
- **Adım 2 (`cyrowallctl snapshot restore-plan`):** Geçerli `inspection_token` + `--confirm` (ve `clean` olmayan snapshot'lar için ek `--confirm-potentially-corrupted`) gerektirir; canlı veriyi doğrudan ezmeyen `selective-copy` veya geri dönüş kopyalı `subvolume-swap` adımlarını açık **Rollback Plan** ile üretir.

---

## 3. Alternatifler ve Ödünleşimler

- **Otomatik `btrfs subvolume` geri çevirme:** Reddedildi (`SR-RESP-01`, `T-10`) — yanlış pozitifte veya bozulmuş olay-anı snapshot'ında kullanıcı verisini kalıcı olarak ezme riski taşır.
- **Btrfs ioctl'lerini doğrudan Rust `unsafe` ile çağırmak:** Reddedildi — bakım/ABI karmaşıklığı ve `unsafe` yüzeyini gereksiz büyütür; sabit yoldan shell'siz `/usr/bin/ionice` + `/usr/bin/btrfs` çağrısı daha denetlenebilir ve yalnızca salt-okunur `statfs(2)` için tek minimal `unsafe` çağrısı gerektirir.
- **Otomatik Btrfs qgroup etkinleştirme:** Reddedildi — büyük masaüstü ağaçlarında çekirdek CPU/G/Ç yükünü belirgin artırabilir; bunun yerine `statfs(2)` boş alan eşiği + adet/gün retention kotası seçildi.

---

## 4. Sonuçlar ve Doğrulama

- **Artılar:** Sıcak yol sıfır bloklama (`max_enqueue <= 7.6 µs`), olay fırtınasına dayanıklı periyodik baseline koruması, açık bozulma ve nested-subvolume uyarıları, sıfır yeni harici Cargo bağımlılığı.
- **Sınırlar:** Gerçek Btrfs loopback/NVMe çekirdek doğrulaması (`scripts/run_vm_btrfs_tests.sh`) tek kullanımlık Fedora VM koşusunu bekler (`VM-Pending`).
