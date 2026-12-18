# CyroWall — Yayın Kontrol Listesi ve Rollback Planı (`docs/RELEASE_CHECKLIST.md`)

**Hedef sürüm:** `v0.1.0` · **Son güncelleme:** 2026-12-18  
**İlgili belgeler:** [INSTALL_FEDORA.md](./INSTALL_FEDORA.md) · [UNINSTALL.md](./UNINSTALL.md) · [CLAIMS_LEDGER.md](./CLAIMS_LEDGER.md) · [KNOWN_LIMITATIONS.md](./KNOWN_LIMITATIONS.md) · [SECURITY_REVIEW.md](./SECURITY_REVIEW.md)

---

## 1. Yayın Öncesi Teknik Kontrol Listesi

### A. Kod, Test ve Güvenlik Kapıları
- [x] `cargo fmt --all -- --check` temiz.
- [x] `cargo clippy --workspace --all-targets --locked -- -D warnings` ve `--all-features` temiz.
- [x] `cargo test --workspace --locked` ve `--all-features` tüm testler geçti.
- [x] `cargo deny check` (`deny.toml`, `ADR-009`) temiz ve `Cargo.lock` güncel.
- [x] `cargo audit --no-fetch` `0` güvenlik açığı (yayın anında çevrimiçi RustSec DB ile tekrar çalıştırılır).
- [x] `docs/SECURITY_REVIEW.md` açık Kritik/Yüksek bulgu sayısı `0` (`SEC-P12-01..09` kapalı).
- [x] `python3 scripts/check_agent_config.py` hatasız.
- [x] Performans smoke kapısı (`bench_harness`) ve `phase13_resource_bench` bütçe içinde.

### B. Paketleme, SBOM, İmzalama ve Doğrulama
- [x] Çevrimdışı Fedora RPM derlemesi (`bash scripts/build_fedora_rpm.sh`) başarılı.
- [x] `python3 scripts/verify_rpm_package.py` 18/18 yol+izin, `systemd-analyze` (`1.9 OK :-)` / `1.0 OK :-)`), derlenmiş SELinux `cyrowall.pp`, `SHA256SUMS` ve geçici OpenPGP imza/1-bayt kurcalama reddi geçti.
- [x] Deterministik CycloneDX 1.5 SBOM (`scripts/generate_sbom.py`, `97` bileşen) üretildi ve doğrulandı.
- [ ] **Yayın anı adımı (insan/bakıcı):** Çevrimdışı (air-gapped) üretim OpenPGP alt anahtarıyla `SHA256SUMS.asc`, `<rpm>.asc`, `rpmsign --addsign` ve imzalı git etiketi (`git tag -s v0.1.0`) oluştur; özel anahtarı kesinlikle repoya/CI'a koyma.
- [ ] **Yayın öncesi / VM adımı (`VM-Pending`):** Temiz Fedora VM'de `scripts/run_vm_packaging_tests.sh` (`dnf install`/`upgrade`/`downgrade`/`remove`, `rpmlint`, canlı SELinux `Enforcing` AVC) ve `scripts/run_vm_soak_24h.sh` koşularını yürütüp sonuçları sürüm notlarına işle.

### C. Dokümantasyon, Uyum ve İddia Defteri
- [x] `README.md`, `docs/USER_GUIDE.md`, `docs/DEVELOPMENT.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/RELEASE_NOTES_v0.1.0.md` güncel.
- [x] Uyum paketi tamam: `PRIVACY.md`, `SECURITY.md`, `THIRD_PARTY_NOTICES.md`, `docs/USER_POLICY_PRECEDENCE.md`, `docs/DATA_HANDLING.md`.
- [x] `docs/CLAIMS_LEDGER.md`: README ve sitedeki her performans/güvenlik iddiası ölçüme/teste bağlı; yasak iddialar ("sıfır veri kaybı", "tüm ransomware'i durdurur", "EDR yerine geçer") yok.
- [x] `docs/KNOWN_LIMITATIONS.md`: Kritik sınırlamalar ve `VM-Pending`/`UX-Pending` maddeler açıkça yazılı.
- [x] `.github/ISSUE_TEMPLATE/` kişisel veri içermeyen hata ve FP şablonları hazır.

### D. Statik Proje Sitesi ve Dağıtım Güvenliği
- [x] `python3 scripts/verify_release_and_site.py --self-test` geçti.
- [x] `python3 scripts/verify_release_and_site.py --site-dir site --headers-file site/_headers --check-docs` `0` ihlal ile geçti (sıkı CSP, HSTS, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, 0 çerez, 0 üçüncü taraf kaynak, `.well-known/security.txt`, yasak iddia yok).
- [ ] **Yayın anı adımı (barındırma):** `site/DEPLOYMENT_SECURITY.md` uyarınca alan adı kayıt ve barındırma hesaplarında donanım anahtarı/2FA, yalnızca HTTPS + HSTS, CAA ve DNSSEC kontrollerini doğrula; canlı URL üzerinde dış HTTP başlık taramasını çalıştır.
- [x] **Kullanıcı yayın onayı:** Kullanıcı Faz 14 çıkış kapısı ve `v0.1.0` yayın kontrol listesini onayladı (2026-12-18).
- [ ] **Bağımsız ikinci kişi doğrulaması (takip maddesi):** Başka bir kişi/geliştirici imza doğrulama + kurulum/test rehberini dış ortamda izler.

---

## 2. Rollback (Geri Alma) Planı

Yayın sonrasında kritik bir güvenlik açığı, yanlış pozitif dalgası, yükseltme regresyonu veya paket bütünlüğü sorunu tespit edilirse aşağıdaki sıralı geri alma planı uygulanır:

### A. Kullanıcı Makinesinde Güvenli Geri Alma (RPM Downgrade / Devre Dışı Bırakma)
1. **Önce askıdaki süreçleri kontrol et (asla otomatik `SIGCONT` yapma):**
   ```bash
   sudo cyrowallctl health-check --pre-lifecycle upgrade --fail-on-suspended
   # Askıdaki süreç varsa incele ve açık onayla çöz:
   sudo cyrowallctl emergency-status
   sudo cyrowallctl emergency-resume <INCIDENT_ID> --confirm
   ```
2. **Müdahale regresyonunda acil güvenli moda düşüş:**
   ```bash
   cyrowallctl mode alert-only --confirm
   # veya korumayı tamamen durdur:
   sudo cyrowallctl disable-protection
   ```
3. **Önceki imzalı RPM sürümüne geri dön veya paketi güvenle kaldır:**
   ```bash
   # Önceki imzalı sürüm varsa (imza ve SHA-256 doğrulamasından sonra):
   sudo dnf downgrade ./cyrowall-<prev-version>.rpm
   sudo cyrowallctl health-check --post-restart --require-daemon

   # İlk sürümde (v0.1.0) önceki RPM yoksa, kullanıcı verisine ve WAL'a dokunmadan kaldır:
   sudo dnf remove cyrowall
   ```
   > `dnf remove` yapılandırma (`/etc/cyrowall`), incident günlüğü (`/var/lib/cyrowall`) ve snapshot'ları silmez; adli kayıtlar korunur ([UNINSTALL.md](./UNINSTALL.md)).

### B. Dağıtım, İmza ve Proje Sitesi Geri Alması (Bakıcı)
1. **İndirme deposu / GitHub Release:** Sorunlu sürümü `pre-release` / geri çekilmiş olarak işaretle; indirme bağlantılarını son bilinen sağlam imzalı sürüme çevir (ilk sürümde indirme bağlantısını geçici olarak askıya al ve bilinen sorun uyarısı yayımla).
2. **İmzalama anahtarı şüphesi varsa:** Çevrimdışı kasadaki önceden hazırlanmış OpenPGP iptal sertifikasını (`revocation certificate`) yayımla, yeni alt anahtar oluştur ve tüm paketleri temiz ortamdan yeniden derleyip imzala.
3. **Statik proje sitesi (`site/`):** Önceki imzalı git commit'ine geri dönüp yeniden dağıt; güvenlik başlıklarını (`_headers`) ve `.well-known/security.txt` dosyasını yeniden doğrula.
4. **Duyuru ve kök neden raporu:** `SECURITY.md` ve `CHANGELOG.md` üzerinden etkilenen sürümleri, kullanıcı kurtarma komutlarını (`emergency-status`, `mode alert-only`) ve düzeltme sürümünü şeffaf biçimde duyur.
