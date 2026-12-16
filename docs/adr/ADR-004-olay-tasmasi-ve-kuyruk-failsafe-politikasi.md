# ADR-004: Olay Taşması (`FAN_Q_OVERFLOW`) ve Kuyruk Fail-Safe Politikası

- **Durum:** Önerildi — Sandbox `FAN_Q_OVERFLOW` deneyi doğrulandı; kullanıcı onayı bekliyor
- **Tarih:** 2026-12-09
- **İlgili gereksinimler:** `SR-DOS-01..03`, `SR-FAIL-02`, `T-03`

## Bağlam
Saldırgan veya yoğun meşru iş yükü (ör. büyük arşiv açma) saniyede on binlerce dosya olayı üreterek çekirdek `fanotify` kuyruğunu (`max_queued_events`, varsayılan `16384`) veya daemon iç kuyruklarını doldurabilir. Faz 02 sandbox PoC'si (`poc_fanotify_unpriv.c`), 20.000 benzersiz dosya patlamasında çekirdeğin 16.384 olaydan sonra `FAN_Q_OVERFLOW` (`read=16385, overflow_events=1`) ürettiğini doğruladı.

## Karar
1. **Her kuyruk, önbellek ve kayan pencere sabit üst sınırlıdır (bounded):**
   - Sıcak yol (`fanotify read -> normalize -> score`) sabit bellekli döngüsel tampon ve sınırlı süreç haritası (LRU/TTL tahliyeli) kullanır; sınırsız `Vec`/`HashMap` büyümesi yasaktır (`SR-DOS-01`).
   - Ağır işler (`exe` SHA-256 — 20 MiB ikilide `37.7 ms` ölçüldü —, entropi örneklemesi, üst süreç zinciri, snapshot, LLM) ayrı, sabit kapasiteli, zaman aşımlı arka plan işçi kuyruklarına devredilir.
2. **Sıfır sessiz kayıp:**
   - Çekirdek `FAN_Q_OVERFLOW` olayı, eBPF ringbuf `drop_count` artışı ve iç işçi kuyruğu redleri ayrı monotonik sayaçlarda tutulur, audit loguna yazılır ve `cyrowallctl status` + kullanıcı bildiriminde **`degraded`** durumu olarak görünür kılınır.
3. **Taşma anında fail-safe müdahale kuralı:**
   - `OBSERVE` ve `ALERT_ONLY` modlarında izleme sürer, `degraded` uyarısı verilir; dosya G/Ç'si asla bekletilmez.
   - `SUSPEND` modunda kuyruk taşması tespit edildiğinde eksik telemetri penceresinde yanlış pozitif/eksik bağlamla hatalı müdahaleyi önlemek için **otomatik `SUSPEND` geçici olarak `ALERT_ONLY` düzeyine düşürülür** (`degraded_cooldown`); kuyruk boşalıp kayan pencere tazelendiğinde (veya kullanıcı onayladığında) normal duruma dönülür.
4. **Erken hacim azaltma:**
   - Kapsam dışı dizinler ve yüksek gürültülü doğrulanmış geçici yollar `FAN_MARK_IGNORE_SURV` (sandbox'ta doğrulandı) ile erken elenir; ancak korunan alan içindeki olaylar "hızlı görünmek için" asla gizlice atılmaz.

## Elenen Alternatifler
- **`FAN_UNLIMITED_QUEUE` kullanımı:** Olay selinde (`T-03`) çekirdek belleğini sınırsız tüketerek tüm sistemi OOM'a sürükler; kesinlikle elendi.
- **Sınırsız kullanıcı alanı kuyruğu:** `cyrowalld`'un `MemoryMax=64M` sınırını aşarak OOM-kill ile çökmesine yol açar; elendi.
- **Taşmada sessiz devam etme:** Körlük penceresini saldırgan lehine gizler (`README.md` §4 #9 ihlali); elendi.

## Sonuçlar
- `cyrowalld` aşırı yük altında bile sabit RSS tavanında kalır ve hiçbir kaybı gizlemez.
- Yoğun meşru iş yükünde `FAN_Q_OVERFLOW` tetiklenme eşiği Faz 04 ve Faz 12 soak testleriyle kalibre edilecektir.
