# CyroWall — Başarı Ölçütleri, Bütçe Hipotezleri ve Kaynak Atfı Gereksinimi

**Faz:** 00 — Ürün tanımı ve başarı ölçütleri  
**Durum:** Kısmi ölçüldü — Sandbox PoC ölçümleri [BENCHMARK_REPORT.md](./BENCHMARK_REPORT.md) içinde kaydedildi; VM-bağımlı bütçeler (`Boşta CPU`, `FAN_OPEN_PERM`, `files-lost-before-stop`) tek kullanımlık Fedora VM koşusuna kadar **hipotez** olarak kalır.
**İlgili belgeler:** [PRODUCT_BRIEF.md](./PRODUCT_BRIEF.md) · [USER_FLOWS.md](./USER_FLOWS.md)

> [!IMPORTANT]
> Bu belgedeki sayısal performans ve token bütçeleri **ölçülmemiş hipotezlerdir**. Faz 02 referans Fedora VM benchmark'ı tamamlanmadan hiçbir sayı "gerçekleşmiş performans" olarak sunulmaz. Bütçe aşımı ilgili fazın çıkış kapısını başarısız sayar.

## 1. Birincil ürün değer metrikleri
Bu iki metrik CyroWall'un gerçek kullanıcı değerini doğrudan ölçer:

1. **Saldırı başına kaybedilen dosya sayısı (`files-lost-before-stop`):**
   - *Tanım:* Sentetik fidye yazılımı simülatörü çalışmaya başladıktan sonra CyroWall'un alarm üretmesine (`ALERT_ONLY`) veya şüpheli süreci durdurmasına (`SUSPEND`) kadar değiştirilen/bozulan korunan dosya sayısı.
   - *Neden kritik:* Düşük CPU veya yüksek olay/s hızı, saldırı 500 dosyayı şifreledikten sonra tepki veriliyorsa kullanıcıyı korumaz.
   - *Raporlama koşulu:* Simülatör yazma hızı (ör. 10, 50, 200 dosya/s), dosya boyutu, canary yerleşimi ve aktif durdurma mekanizması (ADR-010) ile birlikte raporlanır. "Sıfır veri kaybı" iddia edilmez.
2. **Kaynak atfı doğruluğu (`source-attribution-accuracy`):**
   - *Tanım:* Üretilen alarmlarda (a) kanıt yeterliyken doğru fail süreç/executable ve oturum bağlamını bildirme oranı ve (b) kanıt yetersiz/bozulmuşken (ör. hızla çıkan süreç, silinmiş binary, sahte `comm`, yorumlayıcı betiği) tahmin yürütmek yerine `unknown` veya uygun düşük güven düzeyi döndürme oranı.
   - *Hedef ilke:* Yanlış bir meşru sürece atıf oranı %0 hedeflenir; belirsizlikte `unknown` her zaman tahmine tercih edilir.

## 2. Operasyonel ve tespit başarı metrikleri
| Metrik | Tanım | Ölçüm aşaması |
|---|---|---|
| **Tespit gecikmesi** | İlk şüpheli dosya olayından risk eşiğinin aşılıp alarm/müdahale kararının verilmesine kadar geçen süre (ms) | Faz 06, 07, 12 |
| **Sıcak yol olay işleme gecikmesi (p50 / p95 / p99)** | `fanotify read -> normalize -> score` hattında olay başına işlem süresi (μs / ms) | Faz 02, 04, 06, 12 |
| **CPU kullanımı (boşta ve yük altında)** | Korunan dizinlerde etkinlik yokken ve yoğun meşru/sentetik dosya akışında daemon + kullanıcı ajanı CPU yüzdesi | Faz 02, 12 |
| **RSS bellek ve FD kararlılığı** | Daemon ve kullanıcı ajanının yerleşik bellek (RSS) kullanımı ve uzun süreli (soak) yük altında bellek/FD sızıntısı olmaması | Faz 02, 04, 12 |
| **Olay kaybı (`event_drops` / overflow)** | Kuyruk taşması veya çekirdek ring/fanotify overflow nedeniyle düşen olay sayısı (gizli drop = 0; her kayıp görünür sayılır) | Faz 02, 04, 08, 12 |
| **Yanlış pozitif oranı (FP)** | Gerçekçi masaüstü iş yüklerinde (derleme, `git`, tar/zip, fotoğraf düzenleme, IDE indeksleme, yedekleme) üretilen hatalı alarm / hatalı suspend sayısı | Faz 06, 07, 12 |
| **Yanlış negatif oranı (FN)** | Sentetik toplu yazma, canary dokunma, hızlı yeniden adlandırma ve yavaş/kısık hızda saldırı senaryolarında kaçırılan saldırı oranı | Faz 05, 06, 12 |

## 3. Performans ve token bütçesi hipotezleri

### 3.1 Performans bütçesi (hipotez — Faz 02'de kalibre edilecek)
| Bütçe kalemi | Başlangıç hipotezi | Kapsam / not |
|---|---|---|
| **Boşta CPU** | `< %0,5` (tek çekirdek eşdeğeri) | Daemon + kullanıcı oturumu ajanı toplamı |
| **RSS bellek tavanı** | Daemon `≤ 40 MiB`, kullanıcı ajanı `≤ 15 MiB` | Sıcak yol sabit boyutlu harita/pencere sınırlarıyla (soak testinde kararlı) |
| **Sıcak yol p95 işleme gecikmesi** | Notify olayları `≤ 1 ms` (p99 `≤ 5 ms`) | Ağır işler (hash, entropi, atıf, snapshot, LLM) sıcak yol dışında çalışır |
| **Sürekli olay hızı** | `≥ 2.000 olay/s` sürekli akışta sıfır sessiz kayıp | Hedef masaüstü ani dosya patlaması (ör. arşiv açma / derleme) |
| **Olay kaybı (normal yük)** | `0` olay kaybı; taşma anında görünür sayaç ve fail-safe uyarısı | Kuyruk/pencere tavanı zorunlu |
| **Saldırı başına kaybedilen dosya (`files-lost-before-stop`)** | Canary tetiklemeli senaryoda `≤ 5` dosya; canary'siz hızlı toplu yazmada `≤ 25` dosya *(hipotez)* | Simülatör hızına ve ADR-010 mekanizmasına göre Faz 02/12'de doğrulanır |
| **Yanlış pozitif (FP)** | Standart masaüstü iş yükü paketinde `0` otomatik `SUSPEND`; `ALERT_ONLY` FP oranı dokümante ve düşük | Faz 12 FP senaryo paketi ile ölçülür |

### 3.2 Token bütçesi (hipotez)
| Alan | Hipotez bütçesi | Uygulama kuralı |
|---|---|---|
| **Geliştirme ajanı (Antigravity)** | Always-on bağlam `≤ 9.000` token (`check_agent_config.py` ile doğrulanır); oturum başına yalnızca aktif faz `TODO.md` + ilgili dosyalar | Büyük çıktılar dosyaya yazılır; ana rapora yalnızca özet ve yol girer |
| **İsteğe bağlı yerel LLM açıklaması (Faz 11)** | Olay başına giriş `≤ 1.024` token, çıkış `≤ 256` token; zaman aşımı zorunlu | Varsayılan kapalı; yalnızca kullanıcı talebiyle (on-demand), redakte metaveri ile çalışır; hata/aşım durumunda deterministik şablon açıklamasına düşer |

## 4. Kaynak atfı ("Kaynağı belirleme") gereksinimi
CyroWall her alarmda yalnızca olay sayısını değil, **kanıt listesi ve güven düzeyi** taşıyan bir kaynak atfı üretir. Kaynak atfı sıcak yolun dışında, sınırlı kuyruk ve zaman aşımıyla toplanır (kesin kanıt modeli Faz 06 / ADR-011 ile sabitlenir).

### 4.1 Alarmda yer alacak atıf alanları
| Alan | İçerik | Güvenilirlik ve gizlilik sınırı |
|---|---|---|
| **Doğrulanmış süreç kimliği** | PID, süreç başlangıç zamanı, `pidfd` (destekleniyorsa) | PID tek başına güvenilmez; olay anında yakalanan kimlik (Faz 02 `FAN_REPORT_PIDFD`) tercih edilir |
| **Yürütülebilir dosya (`exe`)** | Çözümlenmiş binary yolu, dosya hash'i (sıcak yol dışında), `(deleted)` durumu, yorumlayıcı (python/bash vb.) ayrımı | Süreç adı (`comm`) ve ham `argv` **güvenilmeyen girdidir**; bildirimde tam yol redakte edilir, tam kayıt yalnızca root-only incident günlüğündedir |
| **Üst süreç zinciri (lineage)** | En yakın doğrulanabilen üst süreçler (sınırlı derinlik, ör. 3–5 seviye) | MVP'de **yalnızca bağlamdır**; üst/kardeş süreçler otomatik askıya alınmaz |
| **Oturum ve izolasyon bağlamı** | UID/GID, systemd unit / scope, cgroup yolu, container/Flatpak namespace işareti | Çok kullanıcılı ve sandbox sınırlarını kullanıcıya görünür kılar |
| **Başlatılma ipucu** | Yalnızca kanıt destekliyorsa kısa bağlam (ör. etkileşimli terminal, dosya yöneticisi, tarayıcı alt süreci, systemd kullanıcı servisi) | Kanıt yoksa boş/`unknown` bırakılır; dosya içeriği okunmaz |
| **Kanıt özeti** | Skoru tetikleyen somut sinyaller (canary, yazma/rename hızı, bağlamsal entropi, zaman penceresi) | Kullanıcıya kararın neden alındığını açıklanabilir kılar |

### 4.2 Güven düzeylerinin anlamı
| Güven düzeyi | Ne zaman verilir? | Kullanıcıya anlamı |
|---|---|---|
| **`high`** | Olay anında doğrulanan süreç kimliği (`pidfd`/start-time) + tutarlı yürütülebilir dosya/hash + geçerli oturum bağlamı bir arada mevcut | Kaynak süreç güçlü teknik kanıtla tanımlandı (yine de kesin adli kanıt iddiası değildir) |
| **`medium`** | Süreç kimliği doğrulandı ancak bazı ikincil bağlamlar eksik (ör. yorumlayıcı betiğinin üst zinciri kısmi veya üst süreç çıkmış) | Ana süreç doğrulandı, başlatılma bağlamı kısmi; inceleme önerilir |
| **`low`** | Yalnızca kısıtlı veya geç yakalanan kimlik bilgisi mevcut (ör. silinmiş binary, hızlı sonlanan kısa ömürlü süreç, `pidfd` yok) | Zayıf kanıt; otomatik müdahale yapılmaz (`README.md` §4 madde 3) |
| **`unknown`** | Kimlik doğrulanamadı, PID yeniden kullanımı şüphesi var, kanıtlar çelişkili veya veri eksik | CyroWall tahmin yürütmez; kullanıcıya belirsizliği açıkça bildirir ve otomatik müdahale yapmaz |

## 5. Doğrulama ve kalibrasyon planı
- **Faz 02 (Referans VM PoC):** Boşta CPU/RSS, `fanotify` notify vs permission gecikmesi, olay hızı ve `/proc`+`pidfd` atıf toplama maliyeti ölçülür; §3.1 hipotezleri gerçek hedeflerle güncellenir.
- **Faz 05–07 (Bileşen doğrulaması):** Canary, risk motoru, kaynak atfı (sahte ad/silinmiş exe/yorumlayıcı senaryoları) ve opt-in suspend/resume testleri izole sentetik test ağacında çalıştırılır.
- **Faz 12 (Benchmark ve sertleştirme):** `benchmark-report` skill'i ile p50/p95/p99, CPU, RSS, event drops, `files-lost-before-stop`, soak testi ve FP/FN paketi donanım/kernel bilgisiyle raporlanır.
- **Faz 14 (Claims ledger):** Sitede ve `README.md`'de yer alan her performans ve güvenlik ifadesi bu ölçümlere veya testlere bağlanır; kanıtlanamayan iddialar çıkarılır.
