# CyroWall — Davranış Analizi ve Açıklanabilir Risk Motoru (`DETECTION_MODEL`)

**Faz:** 06 — Davranış analizi ve risk motoru  
**Durum:** Uygulandı ve sentetik replay + soak + benchmark testleriyle doğrulandı (Faz 07 geçişi için kullanıcı onayı bekliyor)  
**İlgili kod:** `crates/cyrowall-core/src/detection/` · `tests/fixtures/detection/` · `crates/cyrowall-core/tests/detection_replay_tests.rs`  
**İlgili gereksinimler:** `SR-RESP-01..05`, `SR-ATTR-01..04`, `SR-CAN-02`, `SR-DOS-01..02`, `SR-FAIL-02`, `DH-01`

---

## 1. Mimari ve Sıcak Yol Bütçesi (`performance.md`, `SR-DOS-01`)

Risk motoru (`DetectionEngine`) yalnızca **açıklanabilir puanlama ve kanıt üretimi** yapar; doğrudan süreç sinyali (`kill` / `pidfd_send_signal`) göndermez (`SR-RESP-03`).

- **Monotonik saat ve sabit halkalı pencere (`RingBucketWindow`):**
  - Her süreç (`ProcessKey::Verified { pid, start_time_ticks }` veya non-eligible `Unverified { pid }`) sabit **32 kovalı** (`WINDOW_BUCKETS = 32`) monotonik halka penceresi tutar (`FileEvent::monotonic_ns`).
  - PID yeniden kullanımı (`start_time_ticks` değişimi) pencere birleşmesine yol açmaz.
  - Farklı dosya (`64` slot) ve farklı dizin (`32` slot) sayımı sabit boyutlu, yığın tahsissiz (`FixedTimestampSet`) yapılarda O(1) sürede güncellenir.
- **Gerçek O(1) LRU tahliye (`BoundedLruTable`):**
  - `max_tracked_processes` (varsayılan `2.048`, tavan `16.384`) ve `max_tracked_groups` (varsayılan `512`, tavan `4.096`) sınırları intruzif çift yönlü indeksle O(1) sürede uygulanır.
  - Taşmada süresi dolmuş (`evicted_expired`) ve kapasite kaynaklı (`evicted_capacity`) tahliyeler ayrı ayrı sayılır; 10.000 PID'li patlamada dahi O(N) tarama oluşmaz.

---

## 2. Sinyaller, Ağırlıklar ve Tek Sinyal Koruması

Tüm ağırlıklar `CyroWallConfig::detection` altında yapılandırılabilir; eşikler `0 < medium < high < critical` sırasını zorlar.

| Sinyal (`SignalId`) | Varsayılan Tavan | Açıklama ve Güvenlik Sınırı |
|---|---:|---|
| `canary_write_or_delete` | `+55` (`>=2` canary: `+65`) | Doğrulanmış canary yazma/değiştirme/rename/silme. Güçlü ancak bağlama duyarlıdır; `SUSPEND` uygunluğu için çoklu sinyal veya kimlik/sağlık kapıları gerekir. |
| `canary_read_only` | `+5` (hard tavan `<=15`) | `SR-CAN-02`: salt okuma asla `HIGH`/`CRITICAL` veya `action_eligible` üretmez. |
| `write_burst` | `+30` | Penceredeki `close_write + modify + create` yoğunluğu (`>=8`: +10, `>=20`: +20, `>=40`: +30). |
| `distinct_files_spread` | `+30` | Penceredeki farklı dosya sayısı (`>=4`: +10, `>=12`: +20, `>=25`: +30). Tek dosya yazan `tar`/`ffmpeg` bu sinyalde 0 alır. |
| `distinct_dirs_spread` | `+24` | Penceredeki farklı dizin sayısı (`>=2`: +8, `>=4`: +16, `>=8`: +24). |
| `rename_delete_ratio` | `+25` | `rename + delete >= 4` ve oran `>= %35` (+15), `>= 12` ve oran `>= %50` (+25). |
| `extension_change` | `+22` | `MovedFrom -> MovedTo` uzantı geçişi veya `.tar.gz`/`.bak` hariç çift-uzantı eklenmesi (`>=3`: +12, `>=10`: +22). **Tek başına güvenilmez.** |
| `contextual_high_entropy` + `magic_byte_destroyed` | `+25` + `+10` | Yalnızca sıkıştırılmış/medya/arşiv/şifreli magic-byte **taşımayan** opak yüksek entropili (`>= 7.5 bit/bayt` veya `>= +1.8` sıçrama) örnekler puan verir. Bilinen belge/metin magic başlığının opak rastgele baytlara dönüşmesi `+10` ekler. |
| `group_fan_out_correlation` | `+35` | `SR-RESP-05`: Aynı `cgroup` / `session` / `(ppid, parent_start)` altında `>= 2` sürecin toplam dosya/dizin/canary etkisi. **Eylem hedefi yine yalnızca tek doğrulanmış süreçtir.** |

### Sert Güvenlik Kapıları
1. **Tek başına yüksek entropi kuralı (`SingleSignalCapApplied`):** Yalnızca entropi/magic sinyali tetiklendiyse skor `entropy_only_score_cap` (`35`, `< thresholds.high`) ile kırpılır ve `action_eligible = false` zorlanır (`README.md` §2).
2. **Olay kaybı / kuyruk taşması (`TelemetryDropDegraded`):** `QueueOverflow` veya `dropped_before > 0` görüldüğünde aktif pencere boyunca `telemetry_degraded = true` işaretlenir, değerlendirme güven düzeyi en az bir basamak düşürülür (`High -> Medium -> Low`) ve `action_eligible = false` zorlanır (`SR-FAIL-02`).
3. **Politika ve Allowlist denetimi (`SR-ATTR-01`, `SR-ATTR-03..04`):** Süreç politikaları asla yalnız `untrusted_comm` ile eşleştirilmez; doğrulanmış `exe_path` (+ isteğe bağlı `exe_sha256`) gerektirir. Yorumlayıcı ikililer (`python*`, `bash`, `sh`, `node` vb.) `VerifiedAllowlist` içine alınamaz. Allowlist'teki bir ikili canary'e yazarsa veya ham skoru `CRITICAL` aşarsa sessizce bastırılmaz; `allowlist_anomaly_audit = true` ile `HIGH` (`ALERT_ONLY`) uyarısı üretilir.

---

## 3. Sıcak Yol Dışı Entropi ve Magic-Byte Örnekleme Bütçesi (`entropy.rs`)

- **Örnekleme boyutu:** Dosya başına varsayılan **`4.096 B`** (tavan `16.384 B`); büyük dosyalarda yalnızca başlık (magic-byte koruyan ilk yarı) ve kuyruk (son yarı) okunur, **tam dosya okunmaz**.
- **Frekans ve CPU/GÇ tavanı:** Monotonik pencere başına en fazla `64` örnek (tavan `512`) ve en fazla `256 KiB` toplam okuma (tavan `2 MiB`). Tavan aşılırsa `SampleOutcome::BudgetExhausted` dönülür.
- **Önce/sonra taban önbelleği:** `(device_id, inode)` tabanları en fazla `1.024` girdiyle (tavan `8.192`) sınırlıdır.
- **Sıfır dosya içeriği (`DH-01`):** Geçici tampon okuma sonrası bellekte sıfırlanır (`buf.fill(0)`); dışarıya yalnızca sayısal `EntropyObservation` çıkar.
- **Tanınan doğal yüksek entropili başlıklar (0 risk puanı):** ZIP/DOCX/ODT, GZIP, ZSTD, XZ, BZIP2, 7z, TAR (`ustar`), PNG, JPEG, GIF, WebP/RIFF, MP4/MOV (`ftyp`), Matroska/WebM, PDF, OGG, FLAC, MP3 (`ID3`), OpenPGP/GPG, `age-encryption.org/v1`, LUKS.

---

## 4. Kalibre Edilmiş Risk Eşikleri ve Sentetik Replay Doğrulaması

Eşikler `tests/fixtures/detection/` altındaki 14 deterministik sentetik senaryo üzerinden türetilmiş ve doğrulanmıştır (`crates/cyrowall-core/tests/detection_replay_tests.rs`):

- **`LOW` (`0..=29`):** Normal masaüstü etkinliği, arşiv/medya/meşru şifreleme/yedekleme okumaları.
- **`MEDIUM` (`30..=59`):** Yoğun ancak meşru toplu yazmalar (ör. `git checkout` / IDE) veya izole tekil sinyaller.
- **`HIGH` (`60..=89`):** Çoklu şüpheli sinyal veya allowlist anomali denetimi; kullanıcı uyarısı (`ALERT_ONLY`), otomatik `SUSPEND` yok.
- **`CRITICAL` (`>= 90`):** Çoklu doğrulayıcı sinyalle yüksek şüpheli fidye yazılımı davranışı; yalnızca `mode == SUSPEND`, doğrulanmış kimlik, degradasyonsuz telemetri ve allowlist dışı durumda `action_eligible = true` olur.

### Sentetik Fixture Sonuç Matrisi (Deterministik Replay — 14/14 Geçti)

| Senaryo Fixture'ı | Kategori | Adım | Tepe Skor | Tepe Seviye | İlk `CRITICAL` Adım | `action_eligible` (`SUSPEND` / `ALERT_ONLY`) |
|---|---|---:|---:|---|---:|---|
| `fp_archive_tar_zstd.json` | Yanlış Pozitif | 45 | 10 | `LOW` | — | `false` / `false` |
| `fp_media_ffmpeg_transcode.json` | Yanlış Pozitif | 9 | 10 | `LOW` | — | `false` / `false` |
| `fp_legit_encryption_gpg_age.json` | Yanlış Pozitif | 6 | 12 | `LOW` | — | `false` / `false` |
| `fp_backup_restic_borg.json` | Yanlış Pozitif | 25 | 5 | `LOW` | — | `false` / `false` |
| `fp_pkg_manager_dnf.json` | Yanlış Pozitif | 19 | 15 | `LOW` | — | `false` / `false` |
| `fp_ide_git_bulk_rewrite.json` | Yanlış Pozitif | 21 | 48 | `MEDIUM` | — | `false` / `false` |
| `fp_entropy_only_single_file.json` | Yanlış Pozitif | 3 | 28 | `LOW` | — | `false` / `false` |
| `fn_canary_triggered_burst.json` | Sentetik Saldırı | 9 | 128 | `CRITICAL` | 5 | `true` / `false` |
| `fn_canary_avoiding_fast_burst.json` | Sentetik Saldırı | 75 | 148 | `CRITICAL` | 22 | `true` / `false` |
| `fn_extension_preserving_overwrite.json` | Sentetik Saldırı | 25 | 101 | `CRITICAL` | 20 | `true` / `false` |
| `fn_slow_rate_attack.json` | Sentetik Saldırı | 60 | 138 | `CRITICAL` | 22 | `true` / `false` |
| `fn_parallel_worker_pool_cgroup.json` | Sentetik Saldırı | 72 | 113 | `CRITICAL` | 34 | `true` / `false` |
| `safety_overflow_degraded.json` | Güvenlik Kapısı | 11 | 143 | `CRITICAL` | 4 | `false` (`degraded=true`, güven düşürüldü) |
| `safety_allowlist_anomaly_audit.json` | Güvenlik Kapısı | 2 | 60 | `HIGH` | — | `false` (`allowlist_audit=true`) |

> [!NOTE]
> Tüm testler sentetik olay dizileri ve izole geçici sandbox dizinleriyle çalıştırılmıştır; canlı zararlı yazılım çalıştırılmaz (`README.md` §4 #13).
