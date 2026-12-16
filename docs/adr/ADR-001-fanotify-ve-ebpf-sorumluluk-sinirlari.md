# ADR-001: `fanotify` ve eBPF Sorumluluk Sınırları

- **Durum:** Önerildi — Kullanıcı onayı ve VM doğrulaması bekliyor (`VM-Pending`: `FAN_REPORT_PIDFD` + eBPF VM yükleme)
- **Tarih:** 2026-12-09
- **İlgili gereksinimler:** `README.md` §2, `SR-ID-01`, `SR-FS-01..03`, `SR-FAIL-04`

## Bağlam
CyroWall dosya sistemi toplu değişikliklerini düşük gecikmeyle izlemeli, süreç kimliğini olay anında doğrulamalı ve Fedora'da SELinux, Secure Boot veya kernel lockdown'ı kapatmadan çalışmalıdır. Faz 02 sandbox PoC'si (`poc_fanotify_unpriv.c`) şu olguları doğruladı:
- Ayrıcalıksız `FAN_MARK_INODE` özyinelemesizdir (alt dizinlerde `0` olay) ve dış hardlink yazmalarını kaçırır (`0` olay).
- `FAN_MARK_FILESYSTEM` ve `FAN_REPORT_PIDFD` için `CAP_SYS_ADMIN` gerekir.
- `fanotify` yazmaları birleştirir (`100× write() + close()` → `1` olay) ve `mmap` yazmalarında `FAN_MODIFY` üretmez (yalnızca `FAN_CLOSE_WRITE`).

## Karar
1. **Birincil dosya olayı katmanı = `fanotify` (ayrıcalıklı `cyrowalld` içinde):**
   - Varsayılan başlatma bayrakları: `FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_DFID_NAME | FAN_REPORT_PIDFD` (Linux 6.2+).
   - İşaret kapsamı: `FAN_MARK_FILESYSTEM` + korunan kök dizin / subvolume filtresi + gürültü azaltma için `FAN_MARK_IGNORE_SURV`.
   - Olay maskesi (gözlem): `FAN_CLOSE_WRITE | FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO | FAN_MODIFY | FAN_ONDIR`.
   - `FAN_REPORT_PIDFD` desteklenmeyen çekirdekte otomatik fallback: `/proc/<pid>/stat` (`starttime`) + UID + `exe` doğrulaması; kimlik güveni düşer ve belirsizlikte `SUSPEND` engellenir.
2. **İkincil / opsiyonel telemetri katmanı = eBPF (yalnızca gözlem, Faz 08):**
   - Yalnızca süreç yaşam döngüsü ve soy ağacı zenginleştirmesi (`sched_process_exec`, `sched_process_exit`, `sys_enter_renameat2`) için sabit boyutlu metadata üretir ve BPF ring buffer üzerinden kullanıcı alanına taşır.
   - eBPF **asla** sinyal (`SIGSTOP`/`SIGKILL`) göndermez, dosya içeriği okumaz veya entropi hesaplamaz. Entropi örneklemesi yalnızca kullanıcı alanında, sıcak yol dışında, sabit boyutlu tamponla yapılır.
   - BTF yokluğu, kernel lockdown (`confidentiality`), SELinux kısıtı veya `CAP_BPF` eksikliğinde sessiz hata olmadan `fanotify`-only moda düşülür ve `cyrowallctl status` içinde gerekçesiyle raporlanır.

## Elenen Alternatifler
- **Yalnızca `inotify`:** Özyinelemeli büyük dizin ağaçlarında watch sınırı ve yarış koşulları yüksek; olay anında `pidfd` ve süreç PID'i vermez.
- **Yalnızca eBPF (dosya olayları dahil):** Secure Boot / kernel lockdown veya BTF eksikliğinde tüm korumayı devre dışı bırakır; VFS kancaları çekirdek sürümleri arasında kırılgan olabilir; MVP için zorunlu bağımlılık kabul edilemez.
- **eBPF içinde entropi hesaplama:** Çekirdek verifier döngü/komut ve sayfa önbelleği okuma sınırlarına takılır; dosya içeriğini çekirdek bağlamında okumak gizlilik/güvenlik riskini büyütür.
- **Ayrıcalıksız `FAN_MARK_INODE`:** Özyinelemesiz olduğu ve aynı-UID saldırgana karşı daemon izolasyonu sağlamadığı için elendi (`T-07`).

## Sonuçlar
- MVP eBPF olmadan eksiksiz çalışır; eBPF Faz 08'de kısa ömürlü süreçlerin kaynak atfını güçlendiren opsiyonel katman olarak eklenir.
- `mmap` ve per-write bayt aralığı kör noktaları `docs/SUPPORT_MATRIX.md` içinde açıkça belgelenir.
