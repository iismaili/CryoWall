# CyroWall TestLab — Rapor (Faz 5)

- **Üretim zamanı (UTC):** `2026-12-26T18:00:02.241624+00:00`
- **CyroWall Commit:** `ca6b262` (`ca6b262efc663afffa5a34b4e75fb78bb160cc52`, branch=`main`, dirty=`True`)

## 1. Ortam / VM Bilgisi

- **Rapor ortamı:** OS=`Fedora Linux 45 (KDE Plasma Desktop Edition)`, Kernel=`7.3.9-300.fc45.x86_64`, Arch=`x86_64`, CPU=`16`
- **Sanallaştırma:** is_vm=`False`, is_container=`True`, virt_type=`container-other` (`systemd-detect-virt --container`)
- **Faz 4 Disposable VM:** virt_type=`oracle`, dmi=`innotek GmbH VirtualBox`, snapshot=`vm-snap-2026-12-26-pre-phase4`, isolation=`cgroup_and_pgroup`, verdict=`PASS`

## 2. Metrikler

| Metrik | Ölçülen | Hedef | Durum |
|---|---:|---:|---|
| Geçerli koşu | `220/220` (`invalid=0`) | `%100` | `PASS` |
| Tespit oranı (SUS-1..5) | `0.4` | `>= 0.95` | `FAIL` |
| Yanlış pozitif (BEN-1..5) | `0.0` | `<= 0.05` | `PASS` |
| Olay gecikmesi p50 / p95 / max (ms) | `1.03 / 2.711 / 110.714` | `p95 <= 2000` | `PASS` |
| Olay kayıp oranı | `0.0` (`3100/3100`) | `0.0` | `PASS` |
| Tekrar (duplicate) oranı | `0.0` | `0.0` | `PASS` |
| SYS dayanıklılık paketi | `True` | `True` | `PASS` |

- **Faz 4 Süreç Müdahalesi (opt-in VM):** verdict=`PASS`, attempts=`1`, pidfd=`True`, suspended_observed=`True`, service_api_verified=`True`, collateral_parent_stopped=`False`

## 3. CPU / RAM / IO (Boşta vs Test)

Hedef süreç: `cyrowalld` | Yük: `SUS-5_watched_sandbox` (`36` işlem) | Kapsam geri yüklendi: `True`

| Pencere | Süre (s) | CPU (%) | RSS Ort / Tepe (MiB) | IO rchar / wchar (KiB) | IO syscr / syscw |
|---|---:|---:|---:|---:|---:|
| Boşta (`idle`) | `0.4688` | `0.0` | `5.977 / 5.977` | `0.0 / 0.0` | `0 / 0` |
| Test (`test`) | `0.2409` | `0.0` | `6.207 / 6.242` | `88.492 / 135.008` | `139 / 206` |
| Fark (`test - idle`) | — | `0.0` | `peak 0.266` | `88.492 / 135.008` | — |

## 4. Kurtarma, GUI ve Paketleme Doğrulaması

- **Kurtarma (Manifest SHA-256):** passed=`True`, verified_fixtures=`8`, tamper_rejected=`True`, btrfs_cli_state=`fallback_rc_1`

## 5. Başarısızlar ve Açık Bulgular

- **[HIGH] `phase3.targets` / `detection_gte_95pct`:** Target detection_gte_95pct not met (measured=0.4, target=0.95)
- **[HIGH] `phase3.scenarios` / `SUS-1`:** SUS-1 detection alert_rate=0.0 below 0.95 target
- **[HIGH] `phase3.scenarios` / `SUS-3`:** SUS-3 detection alert_rate=0.0 below 0.95 target
- **[HIGH] `phase3.scenarios` / `SUS-4`:** SUS-4 detection alert_rate=0.0 below 0.95 target

### Entegrasyon Gözlemleri (Kök Nedenler)

- cyrowalld --observe-ms wires bounded EntropySampler on CloseWrite events and LinuxFanotifyObserver emits per-entry DFID_NAME fingerprints (distinct_files preserved per file).
- When name_to_handle_at(2) is unavailable (e.g. unprivileged/seccomp container), observation falls back to single_root_fallback (distinct_dirs=1), lowering multi-dir spread scores on SUS-1/SUS-3.
- SUS-4 touches only manifest-tracked TestLab canary fixtures (never untracked files); CyroWall CanaryManager only alerts on its own seeded decoy registry.
