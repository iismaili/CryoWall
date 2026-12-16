# ADR-010: Durdurma Mekanizması — `SIGSTOP` vs `cgroup v2 cgroup.freeze` vs `FAN_DENY`

- **Durum:** Önerildi — `SIGSTOP` bypass ve fan-out sandbox'ta ölçüldü (`poc_pidfd_stop.c`); `cgroup.freeze` VM doğrulaması `VM-Pending`; kullanıcı onayı bekliyor
- **Tarih:** 2026-12-09
- **İlgili gereksinimler:** `SR-ID-02`, `SR-RESP-01..05`, `SR-REC-01..03`, `T-07`, `T-08`, `T-10`

## Bağlam
Varsayılan mod `ALERT_ONLY`'dir. Kullanıcı açıkça `SUSPEND` modunu etkinleştirdiğinde CyroWall şüpheli süreci geri alınabilir biçimde durdurmalıdır. Üç çekirdek mekanizması karşılaştırılmıştır:
1. **`pidfd_send_signal(SIGSTOP)`**
2. **`cgroup v2` `cgroup.freeze`**
3. **`fanotify` `FAN_DENY`**

### Faz 02 Deneysel Bulgular (`poc_pidfd_stop.c` — Sandbox'ta ölçüldü)
- **PID reuse koruması:** `pidfd_send_signal` sonlanan süreçte `ESRCH` döndürerek PID yeniden kullanımını engelledi.
- **Aynı-UID saldırgan self-`SIGCONT` (`T-07`):** `SIGSTOP` ile durdurulan süreç (`14 bayt`), aynı-UID kardeş sürecin `kill(pid, SIGCONT)` çağrısından 60 ms sonra **`43 bayt`** yazmaya devam etti (`state_now=S`). **`SIGSTOP` tek başına aynı-UID saldırgana karşı aşılmaya açıktır.**
- **Çok süreçli fan-out (`T-08`):** 4 işçiden 1'ini durdurmak `worker[0]`'ı `5/40` dosyada durdurdu; diğer 3 işçi **`120/120`** dosyayı yazmaya devam etti.

## Karşılaştırma

| Ölçüt | `pidfd_send_signal(SIGSTOP)` | `cgroup v2` `cgroup.freeze` | `fanotify` `FAN_DENY` |
|---|---|---|---|
| **Tek süreç hedefleme güvenliği** | **Yüksek** — yalnızca doğrulanmış tek PID durdurulur | **Riskli (ortak scope'ta)** — `app-*.scope` veya `user@1000.service` içindeki masum kardeş/masaüstü süreçlerini birlikte dondurabilir (`T-10`, `README.md` §4 #8) | Orta — yalnızca yeni `open()` çağrılarını reddeder; zaten açık fd'leri durdurmaz |
| **Aynı-UID `SIGCONT` direnci (`T-07`)** | **Düşük** — aynı UID `SIGCONT` ile devam ettirebilir (izleme+alarm gerekir) | **Yüksek** — standart kullanıcı root-sahipli `cgroup.freeze`'i çözemez (`poc_cgroup_freeze.sh` VM doğrulaması) | **Yüksek** — `SIGCONT` ile aşılamaz |
| **Çok süreçli fan-out (`T-08`)** | Yalnızca aktif yakalanan PID durdurulur | Aynı cgroup'taki tüm işçileri atomik dondurur (ancak MVP'de ağaç dondurma yasaktır) | Her işçi yeni `open()` yaptıkça engeller |
| **Masaüstü G/Ç kilitlenme riski** | **Düşük** (asenkron notify hattı) | Orta (ortak cgroup donarsa masaüstü oturumu kilitlenebilir) | **Yüksek** (senkron `FAN_OPEN_PERM` gerektirir — ADR-008) |
| **Geri alınabilirlik & kurtarma** | `pidfd_send_signal(SIGCONT)` + stop-ownership kontrolü (`ADR-007`) | `cgroup.freeze = 0` (yalnızca CyroWall sahipliğinde izole cgroup'ta güvenli) | Anlık `EPERM` hatası döner (uygulama çökebilir / veri yarım kalabilir) |

## Karar
1. **MVP opt-in `SUSPEND` varsayılan mekanizması = `pidfd_send_signal(SIGSTOP)` + zorunlu self-`SIGCONT` izleme ve yükseltme:**
   - Yalnızca kimliği doğrulanmış (`pidfd` + `starttime` + `exe` + korumalı liste/allowlist kontrolü geçmiş) tekil fail süreç durdurulur; üst/kardeş süreç ağacı MVP'de otomatik durdurulmaz (`README.md` §4, `SR-RESP-05`).
   - **Zorunlu `T-07` azaltımı (`SR-RESP-04`):** CyroWall askıya aldığı her sürecin durumunu (`/proc/<pid>/status` `State`) aktif olarak izler. CyroWall onayı olmadan `T` → `R`/`S` geçişi tespit edildiğinde (aynı-UID self-`SIGCONT` saldırısı):
     - Anında yüksek öncelikli **`SELF_SIGCONT_EVASION`** güvenlik alarmı ve incident kaydı güncellenir (bildirim bastırmasından muaf, `SR-CAN-04`).
     - Politika izin veriyorsa sınırlı sayıda yeniden `SIGSTOP` denemesi + kullanıcıya açık acil müdahale uyarısı verilir; **asla `SIGKILL` gönderilmez**.
2. **`cgroup.freeze` neden MVP varsayılanı olarak elendi (ve gelecek opt-in koşulu)?**
   - Fedora KDE Plasma'da bir terminalden veya oturumdan başlatılan süreçler sıklıkla aynı `app-*.scope` veya `user@1000.service` cgroup'unu paylaşır. Koşulsuz `cgroup.freeze` masum uygulamaları veya masaüstü bileşenlerini dondurarak `T-10` ve "otomatik ağaç durdurma yasağı" değişmezini ihlal eder.
   - `cgroup.freeze` yalnızca **MVP sonrası ayrı bir opt-in politika ve güvenlik incelemesiyle**, hedef sürecin izole ve masaüstü-dışı bir cgroup'ta tek/kapsamlı olduğu kanıtlandığında (ör. izole Flatpak/servis scope'u) değerlendirilebilir.
3. **`FAN_DENY` neden elendi?**
   - Senkron `FAN_OPEN_PERM` bağımlılığı nedeniyle sistem geneli G/Ç kilitlenme riski taşır (`ADR-008`), zaten açık dosya tanıtıcılarını durdurmaz ve meşru uygulamalara `EPERM` dönerek sessiz veri bozulmasına yol açabilir.

## Sonuçlar
- MVP `SUSPEND` davranışı tekil, geri alınabilir ve masaüstü kilitlenmesine karşı güvenlidir; ancak aynı-UID `SIGCONT` ve çok süreçli fan-out'taki doğal sınırlar kullanıcıya ve `THREAT_MODEL.md`'ye şeffaf biçimde yansıtılır.
- `poc_cgroup_freeze.sh` VM koşusuyla `cgroup.freeze`'in `SIGCONT` direnci gelecek opt-in referansı olarak ölçülüp arşivlenecektir.
