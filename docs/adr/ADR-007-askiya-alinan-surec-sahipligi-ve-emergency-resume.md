# ADR-007: Askıya Alınan Süreç Sahipliği ve Acil Kurtarma (`emergency-status` / `emergency-resume`)

- **Durum:** Önerildi — Sandbox PoC (`poc_pidfd_stop.c`, `poc_emergency_and_ipc.py`) doğrulandı; canlı `systemd` watchdog/polkit VM testi `VM-Pending`
- **Tarih:** 2026-12-09
- **İlgili gereksinimler:** `SR-REC-01..05`, `SR-STORE-01..02`, `T-11`, `README.md` §4 #6–7

## Bağlam
CyroWall bir süreci askıya aldığında (`SUSPEND`), daemon çökerse, yükseltilirse, `WatchdogSec` ile yeniden başlatılırsa veya masaüstü/D-Bus arayüzü bozulursa süreç sahipsiz askıda kalabilir (`orphaned-incident`). Tersine, otomatik `SIGCONT` göndermek hem durdurulmuş gerçek bir fidye yazılımını serbest bırakabilir hem de başka bir araçla (`Ctrl+Z`, `gdb`, `strace`) durdurulmuş bir süreci yanlışlıkla devam ettirebilir.

## Karar
1. **Write-ahead bütünlük korumalı incident günlüğü (`SR-REC-01`, `SR-STORE-02`):**
   - `cyrowalld`, herhangi bir sürece `SIGSTOP` göndermeden **önce** root-only (`/var/lib/cyrowall/incidents/journal.jsonl`, `root:root 0600`) eklemeli günlüğe SHA-256 hash zincirli (`prev_hash` + `record_hash`) kaydı yazıp `fsync` eder: `incident_id`, `pid`, `starttime`, `uid`, `exe_path`, `exe_sha256`, `cgroup`, `cyrowall_action`, monotonik + duvar saati zaman damgası.
   - Günlük yazımı veya `fsync` başarısız olursa otomatik `SUSPEND` **iptal edilir** ve `degraded` + `ALERT_ONLY` uyarısı üretilir.
2. **Otomatik `Resume` kesin yasağı (`SR-REC-03`):**
   - Daemon çökmesi, `systemd` restart/backoff, watchdog tetiklenmesi, yükseltme veya `OFF` moduna geçişte **asla otomatik `SIGCONT` gönderilmez**.
   - Daemon her başlangıçta açık `SUSPENDED` incident kayıtlarını `/proc` ile eşleştirip kullanıcıya ve `journald`'ye görünür biçimde bildirir.
3. **Stop-ownership doğrulaması (`SR-REC-02`, `poc_pidfd_stop.c` doğrulandı):**
   - `Resume` öncesi 4 kontrol zorunludur: (a) günlüğün hash zinciri bütünlüğü sağlam, (b) `/proc/<pid>/stat` `starttime` ve `exe` eşleşiyor (`PID reuse` yok), (c) `State == T` (durdurulmuş), (d) `TracerPid == 0`.
   - Günlükte kayıt yoksa → `NOT_CYROWALL_OWNED` (reddedilir).
   - `TracerPid != 0` (`State: t`, ör. `gdb`/`strace`) veya birden fazla stop şüphesi varsa → **`AMBIGUOUS`** olarak işaretlenir; ek açık uyarı ve çift kullanıcı onayı olmadan `SIGCONT` gönderilmez.
4. **Daemon/UI bağımsız acil kurtarma CLI'si (`emergency-status` / `emergency-resume`, `SR-REC-04..05`):**
   - `cyrowallctl emergency-status` ve `cyrowallctl emergency-resume <incident_id>` daemon IPC soketine, `cyrowall-agent`'a ve D-Bus'a **bağımlı değildir**; doğrudan `/var/lib/cyrowall/incidents/journal.jsonl` dosyasını okur, hash zincirini doğrular (`poc_emergency_and_ipc.py` ile 1 baytlık kurcalama reddi doğrulandı) ve `/proc` ile kimliği teyit eder.
   - **Yetki sınırı:** Root-only günlüğü okumak ve doğrulanmış sürece `pidfd_send_signal(SIGCONT)` göndermek için **`pkexec`/polkit veya `sudo`/root** yetkilendirmesi gerektirir; standart aynı-UID saldırgan (`P5`) bu CLI'yi sessizce çağırıp kendi sürecine veya başka süreçlere `SIGCONT` gönderemez.
   - `emergency-resume` sonucunu (`RESUMED_EMERGENCY`, zaman damgası, çağıran UID) aynı hash zincirli günlüğe `fsync` ile ekler.

## Elenen Alternatifler
- **Daemon çökmesinde/kapanışında otomatik `SIGCONT`:** Saldırganın daemon'ı çökerterek (veya yeniden başlatarak) kendini kurtarmasına izin verir ve başka araçla durdurulmuş süreçleri bozabilir; elendi.
- **Yalnızca daemon IPC üzerinden `Resume`:** Daemon çöktüğünde veya yapılandırma hatasıyla açılmadığında kullanıcıyı askıda süreçle baş başa bırakır; elendi.
- **Setuid-root `cyrowallctl` ikilisi:** Saldırı yüzeyini gereksiz büyütür; bunun yerine `polkit`/`pkexec` veya `sudo` ile dar yetkili acil kurtarma ikilisi tercih edilir.

## Sonuçlar
- Daemon, UI, D-Bus veya IPC tamamen çalışmazken bile tek komutluk belgeli ve yetki-sınırlı kurtarma yolu korunur.
- `systemd` `WatchdogSec=30s` + `Restart=on-failure` + `StartLimitBurst=5` davranışı canlı Fedora VM'de doğrulanacaktır.
