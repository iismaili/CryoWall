# CyroWall — `v0.1.0` Final Özet ve `v0.2+` Sonraki Sürüm Backlog'u

**Tarih:** 2026-12-18 · **Sürüm:** `v0.1.0` (Faz 00–14)  
**İlgili belgeler:** [ROADMAP_MASTER.md](../ROADMAP_MASTER.md) · [KNOWN_LIMITATIONS.md](./KNOWN_LIMITATIONS.md) · [CLAIMS_LEDGER.md](./CLAIMS_LEDGER.md) · [RELEASE_CHECKLIST.md](./RELEASE_CHECKLIST.md)

---

## 1. `v0.1.0` MVP Teslimat Özeti

Faz 00'dan Faz 14'e kadar tüm çekirdek mimari, güvenlik değişmezleri (`README.md` §4), tespit/müdahale hattı, opsiyonel eBPF/Btrfs/yerel LLM katmanları, Fedora RPM + SELinux + CycloneDX 1.5 SBOM paketlemesi, güvenlik incelemesi (`SEC-P12-01..09`), uyum belgeleri (`PRIVACY.md`, `SECURITY.md`, `THIRD_PARTY_NOTICES.md`, `USER_POLICY_PRECEDENCE.md`), iddia defteri (`CLAIMS_LEDGER.md`) ve sıfır-üçüncü-taraf statik proje sitesi (`site/`) tamamlanmıştır.

Açık kalan tüm doğrulama öğeleri (`VM-Pending` ve `UX-Pending`) dürüst biçimde işaretlenmiş olup `v0.1.1` / `v0.2.0` öncelik sırasının en başındadır.

---

## 2. Öncelikli `v0.1.1` / `v0.2.0` Backlog'u

### P0 — `v0.1.x` Yayın Sertleştirme (VM & UX Kapama)
1. **Temiz Fedora 41–45 VM doğrulama hattı (`VM-Pending` kapama):**
   - `scripts/run_vm_packaging_tests.sh` (`dnf install`/`upgrade`/`downgrade`/`remove`, `rpmlint`, canlı SELinux `Enforcing` AVC).
   - `scripts/run_vm_soak_24h.sh` (24 saat kesintisiz soak, boşta `< %0,5` CPU ve `systemd-run` cgroup v2 `CPUQuota=25%` / `IOWeight=50` ölçümü).
   - `02-TEKNIK-FIZIBILITE/poc/vm/run_vm_pocs.sh`, `scripts/run_vm_ebpf_matrix.sh` (`CAP_BPF`/verifier), `scripts/run_vm_btrfs_tests.sh` (loopback Btrfs + `ionice`).
   - Canlı KDE Plasma / GNOME D-Bus bildirimi + etkileşimli `polkit` (`pkcheck`) ve gerçek GGUF ağırlıklarıyla yerel LLM çıkarım ölçümü.
2. **İnsan UX ve fayda değerlendirmesi (`UX-Pending` kapama):**
   - Gerçek masaüstü kullanıcılarıyla alarm metni anlaşılırlığı, `Resume` / yanlış pozitif akışı ve deterministik şablon vs yerel LLM karşılaştırması.
3. **Bağımsız geliştirici doğrulaması ve üretim OpenPGP imzası:**
   - İkinci bir kişi tarafından `docs/DEVELOPMENT.md` + `docs/INSTALL_FEDORA.md` + imza doğrulama talimatının baştan sona yürütülmesi ve canlı web sitesi dış TLS/HSTS/CSP/CAA/DNSSEC taraması.

### P1 — `v0.2.0` Güvenlik ve Müdahale İyileştirmeleri
4. **Opsiyonel `cgroup v2` `cgroup.freeze` desteği (`ADR-010`):**
   - Aynı-UID `SIGCONT` kaçış yarış penceresini (`T-07`) kapatmak için yalnızca izole uygulama cgroup'larında (masaüstü oturumunu dondurmayacak güvenlik sınırıyla) opt-in `cgroup.freeze` değerlendirmesi ve ayrı güvenlik incelemesi.
5. **Opt-in süreç ağacı aksiyonu incelemesi (`SR-RESP-05`):**
   - Paralel çalışan kardeş/alt süreçler için varsayılan kapalı, ayrı politika ve güvenlik incelemesi gerektiren opt-in tree-suspend tasarımı.
6. **Uzun süreli nightly `cargo-fuzz` + yapısal mutasyon korpusu:**
   - 10 fuzz hedefi için sürekli gece koşuları ve regresyon korpusu arşivi.
7. **Çevrimiçi `cargo audit` & COPR / imzalı Fedora deposu otomasyonu:**
   - Günlük RustSec advisory kontrolü ve yalnızca imzalı HTTPS depo yayını (kendi kendini güncelleyici eklenmeden).

### P2 — `v0.3.0+` Masaüstü Deneyimi ve Ekosistem
8. **Hafif yerel durum göstergesi / sistem tepsisi (Qt/KDE & GTK, ağsız):**
   - `cyrowall-agent` üzerine yerel Unix socket'ten beslenen, yalnızca redakte durum ve hızlı `status`/`events`/`resume` kısayolu sunan salt-yerel masaüstü arayüzü (bulut/web paneli yok).
9. **Ek Linux dağıtım paketlemesi:**
   - Debian/Ubuntu (`.deb` + AppArmor profili) ve Arch Linux (`PKGBUILD`) paket desteği; tüm çekirdek/güvenlik değişmezleri korunarak.
10. **Gelişmiş yanlış pozitif profili (canlı iş yükü gözlemi):**
    - Uzun süreli gerçek masaüstü iş yükleri (IDE derleme, yedekleme, video düzenleme, senkronizasyon istemcileri) üzerinde eşik kalibrasyonu ve yeni sentetik fixture'lar.
