# KORU — Benchmark Raporu (Faz 02)

**Tarih:** 2026-12-09  
**Hedef ortam (Ölçülen):** Fedora Linux 45 KDE Plasma sandbox, çekirdek `7.3.8-300.fc45.x86_64`, `tmpfs` (`/tmp/koru-poc-*`), `uid=1000` (ayrıcalıksız), eBPF **kapalı**, mod **`OBSERVE`** (salt notify, permission-gating yok).  
**Referans VM durumu:** Ayrıcalıklı Fedora VM benchmark koşusu henüz yapılmadı (`02-TEKNIK-FIZIBILITE/poc/vm/run_vm_pocs.sh`).

## 1. Ölçüm Özeti ve `SUCCESS_METRICS.md` Bütçe Karşılaştırması

| Metrik | `SUCCESS_METRICS.md` Hipotezi | Sandbox PoC Ölçümü (5 koşu, warmup hariç) | Durum |
|---|---|---|---|
| **Sıcak yol olay işleme gecikmesi (notify)** | p95 `≤ 1 ms`, p99 `≤ 5 ms` | p50 `0.51–0.57 µs`, p95 `0.73–1.07 µs`, p99 `1.18–2.86 µs` *(C `fanotify` read+parse)* | **Karşılandı (sandbox PoC)** |
| **Sürekli olay hızı (notify)** | `≥ 2.000 olay/s` (sıfır sessiz kayıp) | `11.397–12.226 olay/s`, `overflow=0` *(2.000 dosya/koşu × 5)* | **Karşılandı (sandbox PoC)** |
| **RSS bellek tavanı (daemon)** | `≤ 40 MiB` | `VmHWM = 2.04 MiB` (`2088 KiB`, 5 koşuda sabit) | **Karşılandı (sandbox PoC)** |
| **Taşma görünürlüğü (`FAN_Q_OVERFLOW`)** | Gizli drop = `0` | 20.000 dosya patlamasında `16385` okuma, `overflow_events=1` | **Doğrulandı (sandbox PoC)** |
| **Kimlik doğrulama (sıcak yol `/proc`+`pidfd`)** | Sıcak yol içinde `≤ 1 ms` | p50 `49.6–95.7 µs`, p95 `73.3–271.1 µs` *(Python üst yükü dahil)* | **Karşılandı (sandbox PoC)** |
| **Ağır atıf (`exe` SHA-256, 20 MiB ikili)** | Sıcak yol **dışında** zorunlu | p50 `37.70 ms`, max `37.80 ms` *(sıcak yolda 37× bütçe aşımı)* | **Sıcak yol dışı zorunluluğu kanıtlandı** |
| **Boşta CPU (daemon + ajan)** | `< %0,5` | — *(uzun süreli servis koşusu VM'de ölçülecek)* | **Ölçülmedi (VM-Pending)** |
| **`FAN_OPEN_PERM` p95 / stall gecikmesi** | ADR-008 ile sınırlı | — *(`CAP_SYS_ADMIN` gerekir)* | **Ölçülmedi (VM-Pending)** |
| **Saldırı başına kaybedilen dosya (`files-lost-before-stop`)** | Canary `≤ 5`, canary'siz `≤ 25` *(hipotez)* | — *(tam detector + response VM koşusu gerekir)* | **Ölçülmedi (VM-Pending)** |
| **Yanlış pozitif / negatif (FP/FN)** | 0 otomatik `SUSPEND` FP | — *(Faz 06/12 iş yükü paketi)* | **Ölçülmedi (Faz 06/12)** |

## 2. Çalıştırılan Komutlar
```bash
gcc -O2 -Wall -Wextra -o /tmp/poc_fanotify_unpriv 02-TEKNIK-FIZIBILITE/poc/poc_fanotify_unpriv.c
/tmp/poc_fanotify_unpriv
python3 02-TEKNIK-FIZIBILITE/poc/poc_attribution_bench.py
```

## 3. Sınırlılıklar
- Ölçümler **bare-metal/VM `btrfs` veya `ext4` yerine `tmpfs`** üzerinde ve ayrıcalıksız `FAN_MARK_INODE` ile yapılmıştır; gerçek disk G/Ç'si ve `FAN_MARK_FILESYSTEM` maliyeti Fedora VM koşusunda (`run_vm_pocs.sh`) yeniden doğrulanacaktır.
- `poc_fanotify_unpriv` içindeki `cpu=35.2%–37.0%` değeri, tek süreçte hem **dosya üreten sentetik yazıcıyı** (`open/write/close/unlink`) hem **okuyucuyu** birlikte çalıştırdığı için yalnızca daemon CPU'su değildir; ayrı süreçli daemon CPU ölçümü VM benchmark'ında ayrıştırılacaktır.
- Bu sonuçlara dayanarak ürünün "düşük kaynaklı" veya "tam performanslı" olduğu iddia edilmez; `docs/SUCCESS_METRICS.md` bütçeleri VM koşusuna kadar **kısmen doğrulanmış hipotez** olarak kalır.
