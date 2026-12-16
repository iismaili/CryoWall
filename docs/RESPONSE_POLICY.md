# CyroWall — Müdahale Politikası, Durdurma Sahipliği ve Acil Kurtarma (`docs/RESPONSE_POLICY.md`)

**Faz:** 07 — Müdahale motoru  
**Durum:** Uygulandı ve sandbox'ta doğrulandı (ayrıcalıklı Fedora VM koşusu Faz 02/12 kapsamındadır)  
**İlgili kararlar ve belgeler:** `ADR-007` · `ADR-010` · `docs/SECURITY_REQUIREMENTS.md` (`SR-ID-02..03`, `SR-RESP-01..05`, `SR-REC-01..05`, `SR-STORE-01..04`) · `docs/DATA_HANDLING.md` · `docs/BENCHMARK_REPORT.md`

---

## 1. Karar-Eylem Ayrımı ve Varsayılan Güvenli Mod (`SR-RESP-01`, `SR-RESP-03`)

- `DetectionEngine` (`crates/cyrowall-core/src/detection/`) **asla** sinyal göndermez; yalnızca açıklanabilir `RiskAssessment` + kanıt listesi üretir.
- Süreç müdahalesi tamamen ayrı `ResponseController` (`crates/cyrowall-core/src/response/controller.rs`) bileşeninden yürütülür.
- **Varsayılan mod `ALERT_ONLY`'dir.** `SUSPEND` modunun etkinleşmesi için hem `mode = "SUSPEND"` hem açık `protected_roots` kapsamı hem de ikinci onay olarak `[response] suspend_opt_in_confirmed = true` zorunludur.
- CyroWall hiçbir koşulda kendi çalışma modunu yükseltmez. Kuyruk taşması (`telemetry_degraded`), düşük/bilinmeyen atıf güveni (`SR-ID-03`) veya incident günlüğü yazma hatası (`CYROWALL-E5002`) durumunda otomatik `SUSPEND` derhal `ALERT_ONLY`'ye düşürülür.

---

## 2. MVP Sınırları (Açık Kullanıcı Bildirimi)

| Eylem | MVP Durumu | Güvenlik Kuralı |
|---|---|---|
| **Askıya alma (`SIGSTOP`)** | Opt-in (`SUSPEND` + `suspend_opt_in_confirmed = true`) | Yalnızca kimliği doğrulanmış tekil süreç; WAL `fsync` öncesi başarısızsa iptal edilir |
| **Devam ettirme (`SIGCONT` / `Resume`)** | Desteklenir (açık onay zorunlu) | Asla otomatik gönderilmez (`SR-REC-03`); stop sahipliği + `/proc` doğrulaması gerekir |
| **Sonlandırma (`Terminate` / `SIGKILL` / `SIGTERM`)** | **MVP'de kapalı** (`terminate_enabled = true` config doğrulamasında reddedilir) | `ReversibleSignal` tipi yalnızca `SigStop`/`SigCont` içerir |
| **Üst/kardeş süreç ağacı askıya alma** | **MVP'de kapalı** (`allow_process_tree_suspend = true` reddedilir) | Lineage yalnızca bağlamdır (`SR-RESP-05`); gelecekte ayrı opt-in ve güvenlik incelemesine tabidir |

---

## 3. Sinyal Öncesi Kimlik Doğrulaması ve `pidfd` Akışı (`SR-ID-02`, `ADR-007`, `ADR-010`)

`LinuxProcessControlOps` (`crates/cyrowall-platform/src/response.rs`) şu sırayı zorlar:

1. `pid <= 1` veya çekirdek iş parçacığı (`PF_KTHREAD`, `pid == 2`, `Kthread: 1`) derhal reddedilir.
2. Tercih edilen yol: önce `pidfd_open(pid, 0)` açılır ve `OwnedFd` içine alınır (FD sızıntısı yapısal olarak engellenir).
3. `pidfd` açıldıktan **sonra** `/proc/<pid>/{stat,status,exe,cgroup}` okunarak `start_time_ticks`, `uid`, `exe_path`, `exe_deleted`/`exe_memfd` ve süreç durumu beklenen hedefle birebir eşleştirilir. Uyuşmazlıkta (PID reuse / `execve` yarışı) sinyal iptal edilir (`IdentityMismatch`).
4. Yalnızca doğrulama geçerse `pidfd_send_signal(pidfd, SIGSTOP|SIGCONT)` çağrılır. Süreç arada sonlandıysa çekirdek `ESRCH` döndürür; yeni PID'e asla sinyal gitmez.
5. **Fallback (`ENOSYS`):** Çekirdek `pidfd_open` desteklemiyorsa, `kill(2)` hemen öncesinde çift `/proc` doğrulaması yapılır ve mekanizma açıkça `fallback_kill_verified` olarak günlüğe kaydedilir.

---

## 4. Değiştirilemez Korumalı Süreçler ve Doğrulanmış Allowlist (`SR-RESP-02`, `SR-ATTR-01`, `SR-ATTR-03`)

`check_protected_process` (`crates/cyrowall-core/src/response/protected.rs`) aşağıdaki süreçleri hiçbir koşulda otomatik askıya almaz:

- **PID 0 ve PID 1** (`init` / `systemd`) ve tüm **çekirdek iş parçacıkları** (`PF_KTHREAD`).
- **CyroWall bileşenleri:** çalışan daemon'ın kendi `(pid, start_time_ticks)` kimliği ile güvenilir sistem yollarındaki `cyrowalld`, `cyrowall-agent`, `cyrowallctl`.
- **Kritik sistem ve systemd oturum birimleri:** `/usr/bin`, `/usr/lib`, `/usr/libexec`, `/usr/sbin` altındaki `systemd`, `systemd-journald`, `systemd-logind`, `systemd-udevd`, `dbus-broker`, `dbus-daemon`, `polkitd`, `auditd`, `sshd`, `init.scope`.
- **Masaüstü oturumu çekirdeği:** güvenilir sistem yollarındaki `sddm`, `gdm`, `kwin_wayland`, `kwin_x11`, `plasmashell`, `ksmserver`, `kded6`, `gnome-shell`, `Xwayland`, `pipewire`, `wireplumber`.
- **Doğrulanmış kullanıcı allowlist'i:** yalnızca mutlak `exe_path` (+ opsiyonel 64-hex `exe_sha256`) eşleşmesiyle çalışır; sahte `comm` (ör. `/tmp/evil` + `comm="plasmashell"`) korunmaz ve genel amaçlı yorumlayıcılar (`python3`, `bash`, `sh`, `node` vb.) allowlist'e alınamaz.

---

## 5. Write-Ahead Bütünlük Korumalı Incident Günlüğü (`SR-REC-01`, `SR-STORE-01..04`)

- Konum: `/var/lib/cyrowall/incidents/journal.jsonl` (dizin `0700`, dosya `0600`, symlink reddi).
- Her satır `schema_version = 1`, monotonik `seq`, `prev_hash` ve SHA-256 `record_hash` taşır.
- **Write-ahead kuralı:** `SIGSTOP` gönderilmeden **önce** `SuspendIntent` (hedef kimlik, risk kanıtı, sınırlı örnek yol `<= 20`, tam kök-only `SourceAttribution`, lineage bağlamı) yazılıp `fsync` edilir. Yazma veya `fsync` başarısız olursa `SIGSTOP` **kesinlikle gönderilmez** (`JournalFailureAborted`, `CYROWALL-E5002`).
- Sinyal sonrası `SuspendOutcome` (mekanizma, gözlenen `State`, `stop_latency_ns`, `files_lost_before_stop`) eklenip `fsync` edilir.
- **Bütünlük ve saklama:** 1 baytlık kurcalama veya yarım kalmış satır tespit edildiğinde yükleme reddedilir ve körlemesine `SIGCONT` gönderilmez. `prune_closed()` yalnızca kapalı kayıtları döndürür; açık `Suspended` / `SuspendPendingWriteAhead` kayıtlarını asla silmez.
- **Redaksiyon (`DH-04`):** Genel bildirimler (`SessionAlert`), IPC (`RedactedIncidentSummary`) ve varsayılan `incident list|show` yalnızca `RedactedIncidentView` döndürür; tam dosya yolları, `cwd`, yorumlayıcı betik yolu ve gizli dizgeler dışarı sızmaz.

---

## 6. Aynı-UID Self-`SIGCONT` İzleme (`ADR-010`, `T-07`) ve Çok Süreçli Fan-Out (`SR-RESP-05`, `T-08`)

- **Self-`SIGCONT` kaçış izlemesi:** `ResponseController::poll_suspended_evasion` askıdaki süreçlerin `/proc/<pid>/status` `State` alanını periyodik denetler (`evasion_poll_interval_ms`). CyroWall onayı olmadan `T` → `R/S/D` geçişi tespit edilirse:
  1. Bildirim bastırmasından muaf (`suppressible = false`) **`SELF_SIGCONT_EVASION`** alarmı ve journal kaydı üretilir.
  2. Politika izin veriyorsa sınırlı sayıda (`max_re_suspend_attempts`, varsayılan `2`, üst sınır `5`) yeniden `SIGSTOP` denenir; **asla `SIGKILL` gönderilmez**.
- **Çok süreçli fan-out:** Aynı oturum/cgroup içinde birden fazla aktif yazıcı (`group_distinct_members > 1`) varsa yalnızca doğrulanmış tekil fail süreç durdurulur; diğer süreçlerin aktif yazması `FanOutPeerWarning` ve `FanOutPeerActivity` ile kullanıcıya bildirilir (otomatik ağaç durdurma yok).

---

## 7. Durdurma Sahipliği, Yeniden Başlatma ve Daemon'sız Acil Kurtarma (`ADR-007`, `SR-REC-02..05`)

- **Otomatik `SIGCONT` kesin yasağı:** Daemon `SIGKILL`/çökme, `systemd` restart, yükseltme kesintisi, yapılandırma hatası veya `disable-protection` sırasında hiçbir süreç otomatik devam ettirilmez (`auto_resumed_count = 0`).
- **Stop-ownership sınıfları:**
  - `cyrowall_owned`: Doğrulanmış açık kayıt + eşleşen `(pid, starttime, uid, exe)` + `State: T` + `TracerPid == 0`.
  - `ambiguous`: `TracerPid != 0` (`gdb`/`strace`), `State: t`, CyroWall öncesinde zaten durmuş süreç veya `SuspendPendingWriteAhead` (WAL sonrası çökme). Normal `--confirm` reddedilir; açık uyarı sonrası `--confirm-ambiguous` çift onayı zorunludur.
  - `not_cyrowall_owned` / `identity_mismatch` / `process_exited` / `not_stopped`: `SIGCONT` kesin olarak reddedilir.
- **CLI ve Acil Kurtarma Komutları (daemon, GUI ve IPC'den tamamen bağımsız):**
  ```bash
  # Redakte incident listesi ve ayrıntı/MVP sınırları
  cyrowallctl incident list [--open-only]
  cyrowallctl incident show <incident_id>

  # Manuel inceleme/onay audit kaydı
  cyrowallctl incident review <incident_id> --decision acknowledged --note "incelendi"

  # Tek adımlı korumayı kapat ve askıdaki süreçleri gözden geçir (asla toplu auto-resume yapmaz)
  sudo cyrowallctl disable-protection

  # Daemon/UI/IPC tamamen çökmüşken acil kurtarma (root / sudo / pkexec zorunlu; SR-REC-05)
  sudo cyrowallctl emergency-status
  sudo cyrowallctl emergency-resume <incident_id> --confirm
  # Belirsiz (AMBIGUOUS) stop sahipliğinde açık çift onay:
  sudo cyrowallctl emergency-resume <incident_id> --confirm --confirm-ambiguous
  ```

---

## 8. Bilinen Sınırlar ve Açık Riskler

- `SIGSTOP`, aynı-UID saldırganın dışarıdan `SIGCONT` göndermesini çekirdek düzeyinde mutlak olarak engellemez; CyroWall bu kaçışı tespit edip alarm ve sınırlı yeniden `SIGSTOP` uygular (`ADR-010`).
- Çok süreçli fan-out saldırılarında tekil süreç askıya alındığında diğer işçiler yazmaya devam edebilir; bu sınır alarmda açıkça raporlanır (`SR-RESP-05`).
- `systemd` watchdog, `polkit` kuralı ve `CAP_SYS_ADMIN` altında `FAN_MARK_FILESYSTEM` + `FAN_REPORT_PIDFD` ile tam servis testi ayrıcalıklı Fedora VM fazlarında (Faz 12/13) doğrulanacaktır.
