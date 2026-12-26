# CyroWall TestLab

CyroWall'un tespit, uyarı, müdahale, kurtarma ve arayüz zincirini zararsız ve deterministik bir simülatörle ölçmek için geliştirilmiş **yalnızca test amaçlı** harness ve simülatör paketidir. Üretim RPM/SBOM paketlerine dahil edilmez.

## Kurulum

- **Gereksinimler:** Linux, Python 3.11+ (çekirdek simülatör ve harness için harici pip bağımlılığı yoktur).
- **Canlı entegrasyon testleri:** Kurulu `/usr/libexec/cyrowalld` + `/usr/bin/cyrowallctl` (veya yerel `target/release` / `target/debug` derlemeleri).
- **GUI testleri (opsiyonel):** `python3-pyside6` (`QT_QPA_PLATFORM=offscreen` ile başsız çalışır).
- Tüm komutlar `CryoWall/` kök dizininden çalıştırılır.

## Koşu

### 1. Zararsız Simülatör (Varsayılan: `--dry-run` + `ALERT_ONLY`)
```bash
./testlab/safe-simulator list
./testlab/safe-simulator run mixed --seed 1337
./testlab/safe-simulator run mixed --seed 1337 --execute   # Yalnız /tmp altında işaretli sandbox'ta çalışır
```

### 2. Birim, Sandbox Güvenlik, Mock Entegrasyon, Kurtarma, GUI ve Paketleme Testleri
```bash
# CI ile birebir aynı set (canlı daemon veya VM gerekmez; süreç müdahalesi CI dışıdır)
python3 -m unittest \
  testlab.tests.test_sandbox \
  testlab.tests.test_scenarios \
  testlab.tests.test_mock_integration \
  testlab.tests.test_recovery \
  testlab.tests.test_reporting \
  testlab.tests.test_packaging \
  testlab.tests.test_process_intervention.TestOptInAndVmSnapshotPreconditions \
  testlab.tests.test_process_intervention.TestPhase4SecurityInvariants -v

# Canlı cyrowalld + PySide6 GUI testleri
python3 -m unittest testlab.tests.test_integration testlab.tests.test_gui_integration -v
```

### 3. Faz 3 Entegrasyon Matrisi (`ALERT_ONLY`, Fail-Closed Precheck)
```bash
python3 -m testlab.harness.cli --repetitions 20 --seed 1337 \
  --output-json docs/testlab/phase3_integration_results.json
```

### 4. Faz 4 Süreç Müdahalesi Testi (Yalnız Manuel / Disposable VM)
CI dışındadır. Yalnız tek kullanımlık VM üzerinde, doğrulanmış snapshot referansı ve açık opt-in ile çalıştırılır; ana makine ve konteynerlerde otomatik reddedilir:
```bash
sudo python3 -m testlab.harness.cli \
  --enable-child-process-test \
  --vm-snapshot-ref vm-snap-pre-test \
  --output-json docs/testlab/phase4_live_vm_result.json
```

### 5. Faz 5 JSON + Markdown Raporu (Boşta vs Test CPU/RAM/IO Dahil)
```bash
python3 -m testlab.harness.report_builder \
  --phase3-json docs/testlab/phase3_integration_results.json \
  --phase4-json docs/testlab/phase4_live_vm_result.json \
  --output-json docs/testlab/phase5_report.json \
  --output-md docs/testlab/phase5_report.md
```

## Temizlik

- Her koşu sonunda `Sandbox.cleanup()` yalnızca manifest'te kayıtlı kendi fixture'larını siler ve `SandboxCyroWallConfig.close()` izleme kapsamını `cyrowallctl unprotect` ile başlangıçtaki boş haline geri yükler; üretim `/etc/cyrowall`, `/run/cyrowall`, `/var/lib/cyrowall` ve `/var/log/cyrowall` dizinlerine asla dokunmaz.
- Yarım kalan bir koşu sonrası `/tmp/cyrowall-testlab-*` dizinleri kalırsa önce içeriği doğrulayın:
```bash
ls -la /tmp/cyrowall-testlab-*
```
Dolu ve kaynağı belirsiz klasörleri topluca silmeyin; yalnızca işaretli (`/.cyrowall-testlab-root`) eski test sandbox'larını temizleyin.

## Sınırlamalar

- **Zararsız simülatör:** Gerçek şifreleme, fidye notu, ağ bağlantısı, yayılma, kalıcılık, savunma kapatma veya snapshot silme içermez.
- **Dış hedef kabul edilmez:** Harici PID, süreç adı, hedef yol veya glob parametresi yasaktır; süreç testi yalnızca harness'in kendi izole child sürecini hedefler.
- **CyroWall MVP gözlemleri:**
  - `cyrowalld --observe-ms` üzerinde sınırlı `EntropySampler` (`CloseWrite`) ve `DFID_NAME` dosya bazlı `entry_fingerprint` aktiftir; `name_to_handle_at(2)` kullanılamayan yetkisiz/seccomp ortamlarda `single_root_fallback` (tek dizin) devreye girer.
  - Btrfs snapshot kurtarma MVP'de otomatik geri yazma yapmaz (`MVP_AUTO_RESTORE_DISABLED = true`); iki aşamalı onaylı rehberli kurtarma ve manifest SHA-256 doğrulaması test edilir.
