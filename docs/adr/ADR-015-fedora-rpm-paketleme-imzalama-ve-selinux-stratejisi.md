# ADR-015 — Fedora RPM Paketleme, İmzalama, SELinux ve Kaldırma Stratejisi

**Tarih:** 2026-12-18  
**Durum:** Önerildi (Faz 13 uygulandı ve izole RPM derleme/doğrulama ile test edildi; temiz Fedora VM kurulum/SELinux `Enforcing`/`rpmlint` koşusu `VM-Pending`)  
**İlgili belgeler:** [INSTALL_FEDORA.md](../INSTALL_FEDORA.md) · [UNINSTALL.md](../UNINSTALL.md) · [SECURITY_REVIEW.md](../SECURITY_REVIEW.md) · [DATA_HANDLING.md](../DATA_HANDLING.md) · [ADR-003](./ADR-003-privileged-daemon-ve-kullanici-oturumu-arayuzu.md) · [ADR-009](./ADR-009-lisans-ve-ebpf-gpl-uyumu.md)

---

## 1. Bağlam

CyroWall, Fedora Linux masaüstü (birincil hedef: Fedora Workstation KDE Plasma) için yerel ve en az ayrıcalıklı bir fidye yazılımı erken müdahale aracıdır. Paketleme stratejisinin şu değişmezleri karşılaması gerekir:
- Varsayılan olarak `ALERT_ONLY`, boş koruma alanı ve devre dışı servis (`90-cyrowall.preset`),
- Ayrıcalık ayrımı: `cyrowalld` (`/usr/libexec/cyrowalld`) + ayrıcalıksız `cyrowall-agent` (`systemd --user`) + `cyrowallctl`,
- SELinux, Secure Boot ve kernel lockdown korumalarının **asla** kapatılmaması,
- Kendi kendini güncelleme ve gelen ağ dinleyicisi olmaması (`PrivateNetwork=yes`, `AF_UNIX`),
- Güncelleme/kaldırma öncesi açık askıda (`SUSPENDED`) olay kontrolü ve kaldırma sırasında kullanıcı verisinin/snapshot'ların izinsiz silinmemesi,
- İmzalı release çıktıları, deterministik CycloneDX 1.5 SBOM ve ağsız/tekrarlanabilir derleme.

## 2. Değerlendirilen Seçenekler

| Seçenek | Artılar | Eksiler | Karar |
|---|---|---|---|
| **A. Standart Fedora RPM `.spec` + yerel çevrimdışı `rpmbuild` + opsiyonel COPR/mock** | Yerel `dnf` entegrasyonu, `systemd-rpm-macros`, SELinux `.pp`, `polkit`/D-Bus/tmpfiles sahipliği, GPG RPM & detached `.asc` doğrulama, sıfır derleme-zamanı ağ çağrısı (`--offline --locked`) | Fedora dışı dağıtımlar için ayrıca uyarlama gerekir (MVP dışı) | **SEÇİLDİ** |
| **B. Flatpak / AppImage** | Masaüstü uygulamaları için kolay dağıtım | Ayrıcalıklı `fanotify` sistem servisi, `systemd` birim sertleştirmesi ve SELinux politika modülü dağıtamaz | Reddedildi |
| **C. `curl \| bash` kurulum betiği + otomatik güncelleyici** | Hızlı dağıtım | Tedarik zinciri riski, `README.md` §4 #19 (self-updater yasağı) ihlali | Reddedildi |

## 3. Karar

1. **RPM paket yapısı (`packaging/rpm/cyrowall.spec`):**
   - İkili dosyalar: `/usr/libexec/cyrowalld`, `/usr/bin/cyrowallctl`, `/usr/bin/cyrowall-agent`.
   - Yapılandırma ve durum: `/etc/cyrowall/cyrowall.toml` (`%config(noreplace) 0600`), `/var/lib/cyrowall/{incidents,canary}` (`0700`), `/var/log/cyrowall` (`0700`), `/usr/lib/tmpfiles.d/cyrowall.conf`.
   - Politika ve birimler: `cyrowalld.service` (`1.9 OK :-)`, `Type=notify`, `WatchdogSec=30s`, `open_by_handle_at` dahil dar `SystemCallFilter`, `MemoryMax=64M`, `TasksMax=32`, `CPUWeight=80`, `IOWeight=50`, `Nice=0`), `cyrowall-agent.service` (`1.0 OK :-)`, `CapabilityBoundingSet=`), `90-cyrowall.preset` (`disable`), `10-no-ebpf.conf` drop-in örneği, `org.cyrowall.policy` (`polkit`), `org.cyrowall.conf` (varsayılan-reddet D-Bus sistem adı koruması).
   - SELinux modülü: `packaging/selinux/cyrowall.{te,fc}` derleme sırasında `checkmodule`/`semodule_package` ile `/usr/share/selinux/packages/cyrowall/cyrowall.pp` olarak paketlenir. `cyrowalld_t` alanına sıfır TCP/UDP soket izni verilir; opsiyonel eBPF izinleri varsayılan kapalı `cyrowall_enable_ebpf` boolean'ı arkasındadır.
   - SBOM: `scripts/generate_sbom.py` tarafından `Cargo.lock` + `Cargo.toml` tabanlı deterministik CycloneDX 1.5 JSON üretilerek `/usr/share/cyrowall/sbom/cyrowall-0.1.0-sbom.cdx.json` yoluna eklenir.

2. **Yaşam döngüsü ve veri koruma kuralları:**
   - `%pre` ve `%preun` betikleri `cyrowallctl health-check --pre-lifecycle upgrade|uninstall` ile açık `SUSPENDED` olayları daemon kapalı olsa dahi kontrol eder ve risk uyarısı + `emergency-resume` komutlarını basar; asla otomatik `SIGCONT` yapmaz.
   - `%postun` güncelleme sonrası `cyrowallctl health-check --post-restart` ile yetim/askıda olay kalmadığını denetler; kesin kaldırmada (`/etc/cyrowall`, `/var/lib/cyrowall`, `/var/log/cyrowall`, `/.cyrowall-snapshots`) hiçbir veriyi silmez. Veri temizliği yalnızca açık onaylı `cyrowallctl purge-data` ile yapılır (durum ve snapshot onayı ayrıdır).

3. **İmzalama, anahtar yönetimi ve tekrarlanabilir derleme:**
   - Dağıtım çıktıları (`*.rpm`, `cyrowall-*-sbom.cdx.json`, `SHA256SUMS`) OpenPGP (Ed25519) ile imzalanır (`rpmsign --addsign` ve/veya detached `.asc`).
   - Özel imzalama anahtarı **asla** git deposunda veya CI gizli olmayan ortamında tutulmaz; çevrimdışı birincil anahtar + şifreli donanım/yedek kopya + süreli imzalama alt anahtarı (yıllık döndürme ve önceden üretilmiş iptal sertifikası) kullanılır.
   - Tekrarlanabilir derleme için sabit `rust-toolchain.toml`, kilitli `Cargo.lock`, `CARGO_NET_OFFLINE=true`, `SOURCE_DATE_EPOCH`, deterministik tar (`--sort=name --owner=0 --group=0`) ve `clamp_mtime_to_source_date_epoch` uygulanır.

## 4. Sonuçlar ve Sınırlar

- Yerel Fedora 45 ortamında çevrimdışı `rpmbuild`, SELinux `.pp` derlemesi, CycloneDX 1.5 SBOM, `systemd-analyze security`, geçici GPG imza/kurcalama reddi ve canlı soket denetimi otomatik doğrulanır (`scripts/build_fedora_rpm.sh`, `scripts/verify_rpm_package.py`).
- Temiz Fedora VM'de `dnf install`/`upgrade`/`downgrade`/`remove`, `rpmlint` ve canlı SELinux `Enforcing` AVC testi `scripts/run_vm_packaging_tests.sh` ile ayrılmış olup `VM-Pending` olarak izlenir.
