# CyroWall — Kullanıcı Hikâyeleri ve Temel Akışlar

**Faz:** 00 — Ürün tanımı ve başarı ölçütleri  
**Durum:** Onaylandı (Faz 00)  
**Mod tanımları ve kapsam:** [PRODUCT_BRIEF.md](./PRODUCT_BRIEF.md) · **Atıf alanları:** [SUCCESS_METRICS.md](./SUCCESS_METRICS.md) (§4)

## 1. Kullanıcı hikâyeleri
- **Kişisel veri koruma:** Fedora KDE Plasma kullanıcısı olarak yalnızca kendi seçtiğim belge/medya dizinlerinin izlenmesini istiyorum; böylece sistem genelinde performans kaybı ve gizlilik ihlali yaşamam.
- **Sürpriz kesinti olmadan deneme:** İlk kurulumda CyroWall'un hiçbir sürecimi otomatik durdurmamasını (`ALERT_ONLY`), önce davranışını görüp güvendikten sonra müdahale modunu kendim açmayı istiyorum.
- **Anlaşılır alarm ve kaynak bilgisi:** Bir alarm geldiğinde yalnızca "şüpheli etkinlik" uyarısı değil; hangi sürecin, hangi kanıtlarla ve hangi güven düzeyiyle işaretlendiğini bilmek istiyorum.
- **Güvenli geri alma (false positive):** Meşru bir yedekleme/arşivleme aracı yanlışlıkla askıya alınırsa sürecin kimliğini doğrulayıp tek adımda güvenle devam ettirebilmek (`Resume`) ve gerekirse allowlist'e eklemek istiyorum.
- **Arıza anında kurtarma:** CyroWall servisi veya masaüstü arayüzü çökerse askıda kalmış bir sürecin kilitli kalmamasını, belgeli bir acil kurtarma komutuyla durumunu görüp çözebilmeyi istiyorum.
- **Kontrollü kaldırma:** CyroWall'u kaldırdığımda korumayı güvenle kapatıp yerel kayıtlarımın silinip silinmeyeceğine kendim karar vermek istiyorum.

## 2. Temel kullanıcı akışları

### Akış 1 — İlk kurulum ve başlangıç
1. Kullanıcı CyroWall paketini Fedora paket yöneticisiyle kurar (imza doğrulaması paket yöneticisi / yayın checksum'ı ile yapılır).
2. Ayrıcalıklı sistem servisi (`systemd`) ve ayrıcalıksız kullanıcı oturumu ajanı (`systemd --user`) başlar.
3. Varsayılan mod **`ALERT_ONLY`** olarak açılır; hiçbir süreç otomatik durdurulmaz ve dosya erişimi bekletilmez.
4. Kullanıcıya görünür durum göstergesi (CLI `cyrowallctl status` + KDE Plasma bildirim/durum özeti) sunulur: aktif mod, izlenen klasör sayısı ve yerel-only çalışma bilgisi.
5. Henüz koruma klasörü seçilmediyse CyroWall sessizce ev dizininin tamamını izlemez; kullanıcıdan kapsam seçmesini ister.

### Akış 2 — Koruma alanı seçimi ve mod / politika yönetimi
1. Kullanıcı `cyrowallctl` (veya ileride yerel arayüz) ile koruma kapsamına alınacak dizinleri (ör. `~/Documents`, `~/Pictures`) açıkça ekler.
2. Çok kullanıcılı sistemde CyroWall yalnızca mevcut kullanıcının kendi dizinlerine izin verir; başka bir kullanıcının yolları o kullanıcının veya yöneticinin açık rızası olmadan eklenmez.
3. İsteğe bağlı olarak kullanıcı bilinen yüksek hacimli meşru araçlar (ör. yedekleme/senkronizasyon aracı) için allowlist kuralı tanımlar; sistem kritik süreçleri varsayılan korumalı listededir.
4. Kullanıcı `SUSPEND` moduna geçmek isterse:
   - CyroWall açık bir onay adımı gösterir: bu modun yüksek güven eşiğinde süreçleri askıya alacağını, yanlış pozitif riskini, `Resume` ve `emergency-resume` kurtarma yollarını belirtir.
   - Yetkilendirme polkit / peer credentials üzerinden doğrulanır (kesin ayrıntı: ADR-003).
   - Durum göstergesi belirgin biçimde `SUSPEND (aktif)` olarak güncellenir.

### Akış 3 — Şüpheli toplu yazma ve alarm
1. Korunan bir dizinde kısa sürede olağandışı toplu yazma/yeniden adlandırma/silme veya canary erişimi oluşur.
2. Sıcak yol risk skorunu hesaplar; eşik aşıldığında sıcak yol dışında kaynak atfı (kanıt listesi + güven düzeyi) derlenir.
3. **Eğer mod `ALERT_ONLY` ise:** Süreç durdurulmaz; kalıcı incident kaydı (root-only) yazılır ve ayrıcalıksız kullanıcı oturumu ajanı üzerinden D-Bus masaüstü bildirimi gönderilir.
4. **Eğer mod `SUSPEND` ise:** Süreç kimliği (`pidfd` / start-time + exe) ve allowlist doğrulandıktan sonra süreç geri alınabilir biçimde askıya alınır (mekanizma: ADR-010); kalıcı incident kaydı oluşturulur ve kullanıcıya yüksek öncelikli D-Bus bildirimi iletilir.
5. **Bildirimde gösterilen redakte özet:**
   - Olay zamanı, incident ID ve CyroWall'un aldığı eylem (`ALERT` veya `SUSPENDED`).
   - Kaynak atfı özeti (yürütülebilir dosya adı/özeti, oturum/unit bağlamı, tetiklenen sinyaller) ve **güven düzeyi** (`high`/`medium`/`low`/`unknown`).
   - Eylem yönlendirmesi: `cyrowallctl incident show <id>` ile ayrıntı inceleme; askıya alınmışsa `Resume` veya inceleme adımları.
   - *(Opsiyonel — Faz 11)* Yerel LLM yalnızca kullanıcı açıkça etkinleştirdiyse ve talep ederse redakte metaveri üzerinden sade dilde açıklama üretir; güvenlik kararı vermez.
6. **Kendini devam ettirme (self-`SIGCONT`) izlemesi:** Askıya alınan süreç dışarıdan (ör. aynı UID'deki saldırgan tarafından) beklenmedik biçimde devam ettirilirse CyroWall bunu tespit eder ve görünür yüksek öncelikli alarm üretir.

### Akış 4 — Yanlış pozitif (false positive) ve süreç devam ettirme (`Resume`)
1. Kullanıcı bildirimi veya `cyrowallctl incident list` çıktısını inceler ve askıya alınan sürecin meşru olduğunu belirler (ör. derleme, arşivleme veya yedekleme).
2. Kullanıcı `cyrowallctl resume <incident-id>` komutunu çalıştırır.
3. CyroWall otomatik olarak `SIGCONT` göndermez; önce kalıcı incident kaydı ile mevcut süreç kimliğini (PID, start-time, executable, mevcut stop durumu) karşılaştırır ve kullanıcıya gösterir.
4. **Durdurma sahipliği kontrolü:**
   - Süreç CyroWall tarafından durdurulduysa ve kimlik birebir eşleşiyorsa kullanıcıdan açık onay alır, ardından süreci devam ettirir ve eylemi incident kaydına işler.
   - Süreç kimliği değişmişse (PID yeniden kullanımı) işlem reddedilir ve kullanıcı uyarılır.
   - Durdurma sahipliği belirsizse (ör. kullanıcı/debugger tarafından da durdurulmuş olabilirse) CyroWall otomatik devam ettirmez; açık uyarı ve ek onay ister.
5. Kullanıcı isterse ilgili doğrulanmış yürütülebilir dosya için allowlist kuralı oluşturur (yalnızca süreç adına göre değil, kanıta dayalı kimlik ile).

### Akış 5 — Acil kurtarma ve fail-safe akışı
1. **Daemon çökmesi, yeniden başlatma veya UI/IPC arızası:**
   - Servis yeniden başladığında kalıcı incident günlüğündeki açık `SUSPENDED` kayıtları denetlenir ve kullanıcıya görünür biçimde raporlanır; otomatik `Resume` yapılmaz.
   - Daemon veya masaüstü bildirimi çalışmıyorsa kullanıcı belgeli acil kurtarma komutlarını (`emergency-status` / `emergency-resume`) kullanır; bu araç yalnızca CyroWall sahipliğindeki kayıtları doğrulayarak listeler ve kullanıcı onayıyla devam ettirir (ayrıntı: ADR-007).
2. **Korumayı kapatma (`OFF`):**
   - Aktif permission-gating (varsa) derhal kaldırılır.
   - Hâlâ askıda olan CyroWall incident kaydı varsa kullanıcıya açık uyarı ve kurtarma komutu gösterilir.
3. **Kuyruk taşması, zaman aşımı veya bileşen hatası:**
   - Olay kaybı, permission timeout veya opsiyonel eBPF yükleme hatası sessiz bırakılmaz; `cyrowallctl status` ve masaüstü bildirimiyle görünür fail-safe durumu bildirilir (ayrıntı: ADR-004, ADR-008).

### Akış 6 — Kaldırma (uninstall)
1. Kaldırma öncesinde CyroWall açık `SUSPENDED` incident kaydı olup olmadığını denetler; askıda süreç varsa kullanıcıyı uyarır ve `Resume` veya inceleme adımı sunar.
2. Koruma servisi durdurulur, aktif fanotify/permission işaretleri temizlenir ve canary dosyaları güvenli biçimde kaldırılır (gerçek kullanıcı dosyalarına dokunulmaz).
3. Yerel yapılandırma, audit log ve incident kayıtları **varsayılan olarak sessizce silinmez**; kullanıcıya silme tercihi açıkça sorulur ve yalnızca açık onayla temizlenir (KVKK/GDPR silme hakkı ve denetim güvenliği).

## 3. Açık rıza ve onay noktaları
| İşlem | Varsayılan durum | Kullanıcı onayı biçimi | Geri alınabilirlik / güvenlik notu |
|---|---|---|---|
| Koruma dizinlerinin seçimi | Boş / kullanıcı seçimi gerekir | Açık dizin ekleme komutu/arayüzü | İstediği zaman çıkarılabilir; başka kullanıcı dizinleri hariç |
| `SUSPEND` modunun açılması | Kapalı (`ALERT_ONLY` varsayılan) | Risk + kurtarma bilgisi sonrası açık opt-in ve yetkilendirme | Tek komutla `ALERT_ONLY` veya `OFF` moduna dönülebilir |
| Askıya alınan süreci devam ettirme (`Resume`) | Otomatik resume yok | Kimlik/durum gösterimi sonrası açık onay | Sahiplik belirsizse ek uyarı; PID reuse durumunda ret |
| Allowlist kuralı ekleme | Yalnızca sistem kritik listesi | Açık kullanıcı komutu | İstenildiğinde kaldırılabilir |
| İsteğe bağlı Btrfs snapshot (Faz 09) | Kapalı | Açık etkinleştirme + "yedek değildir" bilgilendirmesi | Otomatik geri yazım yok; geri yükleme rehberli ve onaylı |
| İsteğe bağlı yerel LLM açıklaması (Faz 11) | Kapalı | Açık etkinleştirme + yerel model bilgisi | Salt açıklayıcı; güvenlik eylemi tetikleyemez |
| Kaldırmada log / incident / yapılandırma silme | Korunur | Kaldırma/temizleme sırasında açık onay | Kullanıcı verisi sessizce silinmez |
