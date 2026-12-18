# CyroWall — Kullanıcı Politikası Önceliği Belgesi (`docs/USER_POLICY_PRECEDENCE.md`)

**Sürüm:** `0.1.0` · **Son güncelleme:** 2026-12-18  
**İlgili belgeler:** [README.md](../README.md) §4 · [PRIVACY.md](../PRIVACY.md) · [docs/RESPONSE_POLICY.md](./RESPONSE_POLICY.md) · [docs/SECURITY_REQUIREMENTS.md](./SECURITY_REQUIREMENTS.md)

---

## 1. Temel İlke

CyroWall kullanıcı adına tek taraflı güvenlik kararı genişletmez. **Kullanıcının açıkça yapılandırdığı politika (kapsam, çalışma modu, dışlama yolları, allowlist ve opsiyonel özellik anahtarları) ile sert güvenlik değişmezleri her zaman önceliklidir.**

- CyroWall kendi kendine izleme kapsamını genişletmez.
- CyroWall kendi kendine müdahale düzeyini yükseltmez (`OFF` → `ALERT_ONLY` → `SUSPEND` geçişi yalnızca açık kullanıcı onayı ve `polkit`/yönetici yetkisiyle yapılır).
- Sürüm yükseltmesi veya şema geçişi (`schema_version 0 -> 1`) kullanıcı müdahale düzeyini asla yükseltmez; belirsiz/eski `SUSPEND` ayarını güvenli biçimde `ALERT_ONLY` düzeyine düşürür.
- Opsiyonel yerel LLM çıktısı yalnızca bilgilendirici düz metindir; hiçbir politika veya süreç eylemini değiştiremez.

---

## 2. Karar Öncelik Sırası (En Yüksekten En Düşüğe)

Bir dosya olayı veya süreç sinyali değerlendirilirken aşağıdaki katı öncelik sırası uygulanır:

| Öncelik | Kural Katmanı | Davranış |
|---|---|---|
| **1 (En yüksek)** | **Sert Güvenlik Değişmezleri (Hard Safety Invariants)** | PID 1, çekirdek iş parçacıkları, CyroWall bileşenleri (`cyrowalld`/`cyrowall-agent`/`cyrowallctl`), kritik masaüstü/oturum süreçleri, kimliği doğrulanamayan (`Unknown`) süreçler ve bozuk/yazılamayan WAL günlüğü durumunda otomatik `SIGSTOP` **kesinlikle yasaktır**. Kullanıcı politikası bu güvenlik kapılarını devre dışı bırakamaz. |
| **2** | **Fail-Safe ve Bozulmuş Telemetri Durumu (`Degraded`)** | Kuyruk taşması (`FAN_Q_OVERFLOW`), userspace olay kaybı veya WAL yazım hatası varken otomatik `SUSPEND` engellenir ve görünür uyarı üretilir (`README.md` §4 #9). |
| **3** | **Kullanıcı Çalışma Modu (`mode`)** | `OFF` → izleme/müdahale kapalı (`permission_gating` otomatik kapatılır). `OBSERVE` → yalnızca ölçüm. `ALERT_ONLY` *(varsayılan)* → alarm ve WAL kaydı, **0 süreç sinyali**. `SUSPEND` → yalnızca yüksek güven eşiğinde geri alınabilir `SIGSTOP`. |
| **4** | **Kullanıcı Kapsam ve Dışlama Kuralları (`protected_roots` & `excluded_paths`)** | Yalnızca kullanıcının açıkça seçtiği koruma kökleri izlenir (kurulumda boş). `excluded_paths` altındaki yollar koruma kökünün içinde olsa dahi hariç tutulur. Çok kullanıcılı sistemde başka bir kullanıcının dizini rıza/yapılandırma olmadan kapsama alınmaz. |
| **5** | **Kullanıcı Doğrulanmış Allowlist'i (`allowlist`)** | Yalnızca yürütülebilir dosya yolu (`exe_path`) ve isteğe bağlı SHA-256 doğrulamasıyla (asla yalnızca süreç adı `comm` ile değil) eşleşen allowlist süreçleri otomatik `SIGSTOP`'tan muaf tutulur; olağandışı davranışta denetim uyarısı üretilir. |
| **6** | **Risk Motoru ve Eşik Politikası** | Yukarıdaki tüm kapılar geçildiğinde ve `mode == SUSPEND` ise `CRITICAL` eşiğinde doğrulanan tek süreç için WAL `fsync` + `pidfd_send_signal(SIGSTOP)` yürütülür. |

---

## 3. Yapılandırma, Onay ve Çakışma Çözümü

- **Atomik yapılandırma ve geri alma (`SEC-P12-01/02`):** `cyrowallctl protect|unprotect|mode|allowlist` komutları önce aday yapılandırmayı doğrular ve `0600` + `O_NOFOLLOW` + `fsync` ile atomik olarak diske yazar; yazım başarısız olursa bellek içi politika değişmez.
- **Korumayı durdurma (`mode off` / `disable-protection`):** Aktif `permission_gating` otomatik kapatılır. Askıda (`SUSPENDED`) kalmış süreçler varsa CyroWall bunları **asla otomatik `SIGCONT` yapmaz**; kullanıcıya kimlik/sahiplik özetini sunar ve açık `--confirm` onayı bekler.
- **Çakışan dışlama / koruma yolları:** Daha spesifik dışlama (`excluded_paths`) her zaman kapsama göre önceliklidir.
- **Yetkisiz değişiklik denemeleri:** `SO_PEERCRED` veya `polkit` (`org.cyrowall.*`) kontrolünden geçmeyen, ya da symlink/`0o002` (world-writable) iznine sahip yapılandırma değişiklikleri reddedilir ve hash zincirli WAL günlüğüne denetim olayı olarak kaydedilir.
