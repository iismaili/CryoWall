# CyroWall `v0.1.0` — Sürüm Notları, Güvenlik Özeti ve Destek Matrisi

**Sürüm:** `0.1.0` (MVP ilk sürüm — Faz 14 yayın paketi)  
**Tarih:** 2026-12-18  
**Lisans:** `MIT OR Apache-2.0` *(opsiyonel eBPF C kaynak kodu `Dual MIT/GPL`, [ADR-009](./adr/ADR-009-lisans-ve-ebpf-gpl-uyumu.md) · [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md))*  
**İlgili belgeler:** [CHANGELOG.md](../CHANGELOG.md) · [CLAIMS_LEDGER.md](./CLAIMS_LEDGER.md) · [KNOWN_LIMITATIONS.md](./KNOWN_LIMITATIONS.md) · [SECURITY_REVIEW.md](./SECURITY_REVIEW.md) · [THREAT_MODEL.md](./THREAT_MODEL.md) · [RELEASE_CHECKLIST.md](./RELEASE_CHECKLIST.md)

---

## 1. Öne Çıkan Özellikler ve Güvenlik Değişmezleri

- **Yerel ve gizlilik odaklı (KVKK/GDPR):** Dosya içeriği saklanmaz (`0 B`), bulut telemetrisi yoktur, gelen ağ bağlantısı dinlenmez (`PrivateNetwork=yes`, yalnızca `AF_UNIX`), kendi kendini güncelleyici yoktur ([PRIVACY.md](../PRIVACY.md)).
- **Güvenli varsayılan:** Kurulumda `mode = "ALERT_ONLY"`, boş `protected_roots`, tüm opsiyonel özellikler kapalı ve servis preset'i `disabled` (`90-cyrowall.preset`).
- **Doğrulanmış, geri alınabilir müdahale:** Açık kullanıcı risk onayıyla `SUSPEND` (`pidfd_send_signal(SIGSTOP)` + PID reuse koruması + SHA-256 hash zincirli `fsync` WAL günlüğü + daemon'sız `emergency-status` / `emergency-resume`). `SIGKILL`, otomatik dosya silme ve otomatik geri yazım MVP'de yoktur.
- **Ayrıcalık ayrımı:** Sertleştirilmiş `cyrowalld.service` (`1.9 OK :-)`) + sıfır-capability `cyrowall-agent.service` (`1.0 OK :-)`, opsiyonel — ajan yokken daemon tam çalışır) + opsiyonel ayrıcalıksız masaüstü GUI alt paketi (`cyrowall-ui`, `noarch` RPM, `python3-pyside6`, root yürütmesi engelli) + `polkit` (`org.cyrowall.policy`) + sistem D-Bus koruma politikası (`org.cyrowall.conf`).
- **Tedarik zinciri şeffaflığı:** Pakete bağlı deterministik CycloneDX 1.5 SBOM (`/usr/share/cyrowall/sbom/cyrowall-0.1.0-sbom.cdx.json`, `97` bileşen), `SHA256SUMS` ve OpenPGP imza doğrulama akışı ([INSTALL_FEDORA.md](./INSTALL_FEDORA.md)).

---

## 2. Tehdit Modeli ve Güvenlik İncelemesi Özeti

- **Tehdit modeli ([docs/THREAT_MODEL.md](./THREAT_MODEL.md)):** Aynı yerel kullanıcı yetkisiyle çalışan fidye yazılımı benzeri toplu dosya bozma, sahte süreç adı (`prctl` `comm` spoofing), PID reuse yarışları, aynı-UID `SIGCONT` kaçışı ve ajan öldürme (`T-07`), symlink/TOCTOU kapsam kaçışı ve kuyruk/bellek DoS saldırılarına karşı katmanlı savunma tasarlanmıştır. Halihazırda `root` yetkisi kazanmış saldırgan, çekirdek/firmware kompromisi ve ağ dosya sistemleri açıkça kapsam dışındadır.
- **Güvenlik incelemesi ([docs/SECURITY_REVIEW.md](./SECURITY_REVIEW.md)):** Tüm çalışma alanı incelenmiştir. Açık **Kritik/Yüksek bulgu sayısı `0`**; tespit edilen `5` Orta ve `4` Düşük bulgunun tamamı (`SEC-P12-01..09`) kapatılıp regresyon testleriyle doğrulanmıştır. Workspace genelinde `#![forbid(unsafe_code)]` etkindir; audited `unsafe` yalnızca `cyrowall-platform` içindeki `5` dar syscall/FFI sarmalayıcı modülüyle sınırlıdır (`cyrowall-core`, `cyrowall-events`, `cyrowalld`, `cyrowall-agent`, `cyrowallctl` `%0 unsafe`).
- **Tedarik zinciri ve ayrıştırıcı güvenliği:** `cargo deny check` temiz, `cargo audit --no-fetch` `0` zafiyet, `10` fuzz hedefi (`4.096` mutasyon fuzz-smoke `0` panik), `4` golden redaksiyon testi birebir geçti.

---

## 3. Desteklenen Performans ve Doğruluk Sonuçları (`CLAIMS_LEDGER.md`)

Tüm değerler Fedora 45 sandbox ortamında ölçülmüştür ([docs/BENCHMARK_REPORT.md](./BENCHMARK_REPORT.md), [docs/TEST_MATRIX.md](./TEST_MATRIX.md)):

- **Sıcak yol gecikmesi (`50k` olay, `64` PID):** `p50=523 ns`, `p95=609 ns`, `p99=660 ns`, medyan `1.55M olay/s`, `0` olay kaybı (`phase13_resource_bench`).
- **Bellek tavanı & hızlandırılmış soak:** `10k` PID selinde tepe `VmHWM=13.4–14.8 MiB`; `250k`-olay soak'ta `0 KiB` RSS artışı (`17.3 MiB` sabit) ve `0` FD sızıntısı.
- **Sentetik `files-lost-before-stop` (`50–500 dosya/s`, canlı `pidfd SIGSTOP`):** Canary tetiklemeli saldırıda **`3/3/3`** dosya, canary'den kaçınan hızlı patlamada **`14–20`** dosya, `0` drop.
- **Sentetik FP/FN ve kaynak atfı:** `0/8` FP `SUSPEND`, `6/6` sentetik saldırı tespiti, **`8/8 (%100)`** doğru kaynak atfı ve **`0/8 (%0,0)`** yanlış meşru sürece atıf.
- **Opsiyonel masaüstü GUI (`cyrowall-ui`) ayak izi (`scripts/measure_ui_footprint.py`, 5 koşu, `QT_QPA_PLATFORM=offscreen`):** Medyan ilk çizim **`610 ms`** (ölçüm sonrası hedef `<= 1000 ms`), medyan boşta `VmRSS` **`91.5 MiB`** / tepe `VmHWM` **`91.6 MiB`** (ölçüm sonrası hedef `<= 128 MiB`). 2.000 sentetik redakte olayda sanallaştırılmış tablo + deterministik sayfalama (`10/25/50/100`) doğrulanmıştır.

---

## 4. Desteklenen Fedora / Çekirdek / Dosya Sistemi Matrisi

| Bileşen / Platform | Destek Durumu | Davranış ve Sınır | Doğrulama Durumu |
|---|---|---|---|
| **Fedora Linux 41–45 (KDE Plasma / GNOME, `x86_64` / `aarch64`)** | **Birincil hedef** | RPM paketi, `systemd` + `polkit` + D-Bus bildirimleri | Sandbox'ta RPM derleme/doğrulama geçti (Fedora 45, `7.3.8`); temiz VM `dnf` yaşam döngüsü `VM-Pending` |
| **Linux `6.2+` (`FAN_REPORT_PIDFD`, `FAN_MARK_IGNORE_SURV`)** | **Tam destek** | Olay anında çekirdek `pidfd` yakalama + düşük PID reuse riski | Başlık/sandbox doğrulandı; ayrıcalıklı VM `VM-Pending` |
| **Linux `5.8` – `6.1`** | **Kısmi (Güvenli düşüş)** | `/proc/<pid>/stat` (`starttime`) + `exe` doğrulaması; belirsizlikte `SUSPEND` yasak | Birim/entegrasyon testli |
| **SELinux (`Enforcing`)** | **Destekli (asla kapatılmaz)** | Paketli `cyrowall.pp` modülü (sıfır TCP/UDP izni; `cyrowall_enable_ebpf` varsayılan `off`) | Modül `checkmodule`/`semodule_package` ile derlendi; canlı `Enforcing` AVC testi `VM-Pending` |
| **Secure Boot + Kernel Lockdown (`integrity` / `confidentiality`)** | **Destekli (asla kapatılmaz)** | `fanotify`/`pidfd`/Btrfs etkilenmez; eBPF reddedilirse görünür uyarı ile `fanotify`-only düşüş | Birim/probe testli; VM `VM-Pending` |
| **Btrfs (ana subvolume)** | **Destekli (opsiyonel RO snapshot)** | Yedek değildir; `0700 root:root` izolasyonu, nested subvolume uyarısı, 2 aşamalı manuel restore planı | Sandbox sim/probe testli; canlı loopback VM `VM-Pending` |
| **ext4 / XFS (yerel disk)** | **Tam destek (`fanotify`)** | Snapshot katmanı devre dışı; dosya koruma ve `ALERT_ONLY`/`SUSPEND` tam çalışır | Sandbox/birim testli |
| **NFS / SMB / FUSE / OverlayFS** | **Desteklenmez / Kısmi** | Çekirdek olay görünürlüğü sınırlıdır; koruma garantisi verilmez ve kullanıcı uyarılır | [SUPPORT_MATRIX.md](./SUPPORT_MATRIX.md) |

---

## 5. Bilinen Riskler, Sınırlamalar ve Açık Doğrulamalar

Tam liste [docs/KNOWN_LIMITATIONS.md](./KNOWN_LIMITATIONS.md) belgesindedir:

1. **Sıfır veri kaybı garantisi yoktur:** Btrfs snapshot yedekleme değildir; harici/çevrimdışı yedekleme zorunludur. CyroWall antivirüs veya kurumsal EDR yerine geçmez.
2. **Aynı-UID `SIGCONT` yarış penceresi (`T-07`) ve çok yavaş trickle saldırılar:** `cyrowalld` kaçışı yoklama aralığında yakalayıp yeniden durdurur ancak kısa bir pencere kalır; 30 sn hız eşiği altındaki canary'siz yavaş değişiklikler kaçabilir.
3. **Root/çekirdek kompromisi kapsam dışıdır (`README.md` §4 #14).**
4. **Temiz Fedora VM doğrulamaları (`VM-Pending`):** `scripts/run_vm_packaging_tests.sh` (`dnf install`/`upgrade`/`downgrade`/`remove` çekirdek `cyrowall` ve opsiyonel `cyrowall-ui`, `rpmlint`, canlı SELinux `Enforcing` AVC), `scripts/run_vm_soak_24h.sh` (24s soak + cgroup v2), `run_vm_pocs.sh`, `run_vm_ebpf_matrix.sh`, `run_vm_btrfs_tests.sh`, canlı GNOME/KDE Wayland pencere + etkileşimli `polkit`/D-Bus bildirim oturumu ve gerçek GGUF çıkarımı tek kullanımlık ayrıcalıklı VM koşusu beklemektedir.
5. **Masaüstü GUI kapsam sınırları:** `cyrowall-ui` yalnızca mevcut IPC v1 üzerinden çalışan ince bir istemcidir; daemon kapalıyken acil kurtarma (`emergency-status` / `emergency-resume`), `--sensitive` tam dosya yolu incelemesi, iki aşamalı Btrfs geri yükleme (`snapshot restore-plan`) ve allowlist/canary dosya yönetimi CLI (`cyrowallctl`) üzerinde kalır. GUI içinde bu adımlar için yalnızca kopyalanabilir salt-metin komut rehberi sunulur.
6. **İnsan kullanıcı deneyimi testi (`UX-Pending`):** Bildirim anlaşılırlığı, `Resume` akışı, GUI erişilebilirlik/ekran okuyucu (Orca) gerçek oturum değerlendirmesi ve yerel LLM fayda testi gerçek kullanıcı değerlendirmesi beklemektedir.
