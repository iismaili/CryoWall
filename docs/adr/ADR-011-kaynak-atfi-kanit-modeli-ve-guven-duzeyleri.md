# ADR-011 — Kaynak Atfı Kanıt Modeli, Güven Düzeyleri ve Sıcak Yol Dışı Bütçe

**Durum:** Önerildi (Faz 06 uygulandı ve sentetik testlerle doğrulandı; kullanıcı onayı bekliyor)  
**Tarih:** 2026-12-15  
**İlgili gereksinimler:** `SR-ATTR-01..04`, `SR-ID-01..03`, `SR-DOS-01..02`, `DH-01..04`, `T-01`, `T-09`  
**İlgili tasarım belgeleri:** [ATTRIBUTION_MODEL.md](../ATTRIBUTION_MODEL.md) · [DETECTION_MODEL.md](../DETECTION_MODEL.md)

---

## 1. Bağlam

Fidye yazılımı alarmlarında yalnızca "N dosya değişti" demek kullanıcıya hangi sürecin veya betiğin eylemi başlattığını göstermez. Ancak Linux'ta süreç adları (`comm`, `argv[0]`) kullanıcı alanı tarafından kolayca sahtelenebilir (`prctl(PR_SET_NAME)`), kısa ömürlü süreçler `/proc` okunmadan çıkabilir, PID'ler hızla yeniden kullanılabilir (`T-01`), saldırganlar `/memfd:` veya silinmiş ikililerle iz gizleyebilir (`T-09`) ve yürütülebilir SHA-256 / RPM paket sorguları sıcak yolda çalıştırılırsa 1 ms gecikme bütçesini katbekat aşar (Faz 02 ölçümü: 20 MiB SHA-256 ≈ `37.7 ms`).

---

## 2. Alınan Kararlar

### 2.1 Sıcak Yol Ayrımı ve Sınırlı Kuyruk (`SR-ATTR-02`, `SR-DOS-02`)
- Kaynak atfı (`SourceAttributionEngine`) risk skorlama motorundan **bağımsız bir bileşen** olarak sıcak yolun dışında çalışır.
- Sıcak yol, yüksek/kritik riskli olayların olay-anı kimliğini (`ProcessIdentity`) sabit boyutlu `BoundedRingQueue` (varsayılan `256`, tavan `2.048`) kuyruğuna O(1) sürede atar; taşmada görünür `requests_dropped_overflow` sayacı artar.
- Ağır işlemler için kesin üst sınırlar zorlanır:
  - Yürütülebilir SHA-256 yalnızca düzenli, silinmemiş dosyalarda `max_exe_hash_bytes <= 64 MiB` (varsayılan `32 MiB`) tavanıyla ve `(dev, ino, mtime_ns, size)` anahtarlı sınırlı LRU önbellekte (`<= 4.096`, varsayılan `512`) hesaplanır.
  - Üst süreç zinciri en fazla `5` (varsayılan `4`) derinlikle, döngü ve üst-PID reuse (`parent_start_ticks > child_start_ticks`) kontrolüyle toplanır.
  - Paket sahipliği sorgusu (`/usr/bin/rpm -qf -- <exe>`, kabuksuz) `50..=1000 ms` (varsayılan `250 ms`) zaman aşımıyla sınırlıdır; aşımda alt süreç öldürülür ve `PackageOwnership::TimedOut` döner.

### 2.2 Kanıta Dayalı Güven Düzeyi ve `UNKNOWN`-Üstünlüğü İlkesi
- Her atıf sonucu yapılandırılmış `Vec<AttributionEvidence>` listesiyle birlikte dört seviyeden birini döner: `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`.
- **Çelişki veya eksik kimlikte tahmin yasağı:** Olay-anı `start_time_ticks` yoksa, canlı `/proc/<pid>/stat` okunamıyorsa veya canlı `start_time_ticks` / `uid` olay-anı kaydıyla çelişiyorsa (PID reuse), motor başka bir sürece atıf yapmaz; `ContradictionDetected` / `MissingEvidence` kanıtıyla **`UNKNOWN`** döner.
- **Sahtecilik ve izolasyon tavanları:**
  - `exe_deleted` veya `exe_memfd` -> en fazla **`LOW`** (otomatik müdahale yasak).
  - `Flatpak` / `Container` / `NestedPidNamespace` veya `LD_PRELOAD` tespiti -> en fazla **`MEDIUM`** ve açık kanıt kaydı.
  - `comm != exe_basename` (15 baytlık çekirdek kırpması dikkate alınarak) -> `comm_spoofed = true` + `CommSpoofingIndicator`.
  - Yorumlayıcı ikilileri (`python*`, `bash`, `sh`, `node` vb.) `VerifiedAllowlist` politikasına kabul edilmez (`SR-ATTR-03`).

### 2.3 Veri Minimizasyonu ve Katmanlı Redaksiyon (`DH-04`)
- `/proc/<pid>/environ` taraması yalnızca `LD_PRELOAD` varlığı için boolean döndürür; ortam değişkeni değerleri saklanmaz.
- Yorumlayıcı argümanları `redact_cmdline_summary` ile sır/token maskelemesinden geçirilir.
- Kullanıcı oturumu ajanı, bildirimler ve genel loglar yalnızca `RedactedAttributionSummary` alır (tam yol, `cwd` ve betik tam yolu çıkarılır).

---

## 3. Sonuçlar ve Değiş-Tokuşlar
- **Artılar:** Sıcak yol gecikmesi (~1 µs p95) ağır hash/RPM maliyetinden tamamen yalıtılır; PID reuse veya sahte `comm` yanlış masum sürece atıf yapılmasını engeller; tüm kararlar denetlenebilir kanıt taşır.
- **Sınırlar:** Çok kısa ömürlü (< birkaç ms) süreçler `fanotify` bildiriminden sonra `/proc` okunmadan çıkarsa `UNKNOWN` dönebilir; bu durumun azaltılması opsiyonel Faz 08 eBPF `exec`/`exit` telemetrisiyle ek bağlam sağlanarak iyileştirilebilir (MVP'de zorunlu değildir).
