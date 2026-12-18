# Changelog

Bu dosya CyroWall projesindeki kayda değer değişiklikleri [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) biçiminde ve [Semantic Versioning 2.0.0](https://semver.org/) kuralına uygun olarak belgeler.

---

## [0.1.0] — 2026-12-18 (İlk MVP Sürüm Adayı)

### Eklenenler
- **Çekirdek ve Dosya Olayı Toplama (Faz 03–04):** 6 crate'li Rust workspace (`cyrowall-events`, `cyrowall-core`, `cyrowall-platform`, `cyrowalld`, `cyrowall-agent`, `cyrowallctl`), Linux `fanotify` gözlem adaptörü (`FAN_CLASS_NOTIF`), ayrık opt-in `PermissionEventGate`, sabit kapasiteli kuyruklar (`BoundedRingQueue`, `BoundedProcessMap`), görünür taşma/hata bildirimleri (`CYROWALL-E*`) ve sürümlü yapılandırma (`schema_version = 1`, `0 -> 1` güvenli migration).
- **Canary Yönetimi (Faz 05):** Kurulum başına yerel tohumlu decoy yerleşimi, `(dev, ino)` + opsiyonel `name_to_handle_at(2)` kimlik doğrulaması, kararlı durumda `0 B` yeniden yazım ve güvenli temizleme (`ADR-005`).
- **Davranışsal Risk Motoru ve Kaynak Atfı (Faz 06):** Sabit bellekli O(1) pencereli risk skorlayıcı, sıcak yol dışı dosya-türü bağlamlı entropi örneklemesi (`<= 16 KiB`, `0 B` içerik saklama), kanıtlı ve güven düzeyli kaynak atfı (`ADR-011`, sahte `comm`/silinmiş exe/`memfd`/yorumlayıcı/Flatpak/PID reuse koruması, yetersiz kanıtta `unknown`).
- **Müdahale Motoru ve Acil Kurtarma (Faz 07):** Politika kapılı `ResponseController` (varsayılan `ALERT_ONLY`, açık onaylı `SUSPEND`), `pidfd_open`/`pidfd_send_signal(SIGSTOP|SIGCONT)` + başlangıç zamanı/exe doğrulaması, SHA-256 hash zincirli `fsync` WAL incident günlüğü, stop-ownership denetimi, aynı-UID self-`SIGCONT` kaçış izleme ve daemon'dan tamamen bağımsız `emergency-status` / `emergency-resume` (`ADR-007`, `ADR-010`).
- **İsteğe Bağlı eBPF Telemetri Katmanı (Faz 08):** Varsayılan kapalı, salt-telemetri `libbpf CO-RE` eBPF programı (`bpf/cyrowall_telemetry.bpf.c`, `Dual MIT/GPL`, 96 B `v1` ABI), ELF lisans doğrulama, `fanotify`+`eBPF` tekilleştirme ve çekirdek/BTF/SELinux/lockdown uyumsuzluğunda görünür `fanotify`-only düşüşü (`ADR-012`).
- **İsteğe Bağlı Btrfs Salt-Okunur Snapshot Desteği (Faz 09):** `statfs(2)` tespit, `0700 root:root` izolasyonu, ayrı periyodik/olay-sonrası kotaları, iç içe subvolume uyarısı, asenkron `ionice`/zaman aşımlı işçi ve iki aşamalı onaylı manuel restore planı (`ADR-006`).
- **Kullanıcı Deneyimi ve Ayrıcalık Ayrımı (Faz 10):** Sürüm `v1` Unix socket IPC (`SO_PEERCRED` + fail-closed `polkit` XML), sıfır-capability `systemd --user` `cyrowall-agent` (`1.0 OK :-)`), TR/EN freedesktop D-Bus bildirimleri, tam `cyrowallctl` UX akışı (`status`/`protect`/`unprotect`/`mode`/`events`/`incident`/`resume`/`false-positive`/`allowlist`/`export-report`) (`ADR-003`, `ADR-013`).
- **İsteğe Bağlı Yerel Olay Açıklayıcı (Faz 11):** Varsayılan `0`-token deterministik TR/EN şablon açıklayıcı ve varsayılan kapalı, ağsız (`unshare -r -n` + `env_clear()` + `prlimit`) yerel LLM alt süreç adaptörü (`<= 1.024` / `<= 256` token tavanı, `ADR-014`).
- **Güvenlik Sertleştirme ve Testler (Faz 12):** Güvenlik incelemesi (`docs/SECURITY_REVIEW.md`, `SEC-P12-01..09` kapatıldı), `16` deterministik FP/FN fixture, `4` golden redaksiyon testi, `10` fuzz hedefi (`4.096` mutasyon fuzz-smoke), canlı Linux düşmanca testler ve hızlandırılmış `250k`-olay soak.
- **Fedora Paketleme ve Tedarik Zinciri (Faz 13):** Çevrimdışı Fedora RPM (`packaging/rpm/cyrowall.spec`), sertleştirilmiş `cyrowalld.service` (`1.9 OK :-)`) ve `cyrowall-agent.service` (`1.0 OK :-)`), derlenmiş SELinux modülü (`cyrowall.pp`), D-Bus/`polkit`/`tmpfiles`, deterministik CycloneDX 1.5 SBOM (`97` bileşen), `health-check`/`diagnose`/`purge-data` ve `ADR-015`.
- **Dokümantasyon, Uyum ve Statik Site (Faz 14):** `PRIVACY.md`, güncel `SECURITY.md`, `THIRD_PARTY_NOTICES.md`, `docs/USER_POLICY_PRECEDENCE.md`, `docs/CLAIMS_LEDGER.md`, `docs/KNOWN_LIMITATIONS.md`, `docs/RELEASE_CHECKLIST.md` (+ rollback planı), `docs/V0_2_BACKLOG.md`, kişisel verisiz `.github/ISSUE_TEMPLATE/` ve sıfır-üçüncü-taraf statik proje sitesi (`site/`).
- **Opsiyonel Masaüstü GUI İnce İstemcisi (`cyrowall-ui`, UI Faz 01–07):** Ayrıcalıksız Python 3 + PySide6 (Qt 6) masaüstü istemcisi (`ui/`), yerel Unix socket IPC v1 entegrasyonu, Genel Bakış / Uyarılar & Askıdaki Süreçler / Koruma & Ayarlar / Olay Geçmişi (filtreleme, sanallaştırılmış tablo, sayfalama, redakte dışa aktarma) / Kurtarma ekranları, WCAG AA açık/koyu tema + HiDPI/klavye erişilebilirliği, ayrı opsiyonel `cyrowall-ui` `noarch` Fedora RPM alt paketi (`packaging/rpm/cyrowall.spec` + FreeDesktop `.desktop`/SVG) ve ayak izi ölçüm betiği (`scripts/measure_ui_footprint.py`).

### Güvenlik
- Varsayılan mod `ALERT_ONLY`, kurulumda servis preset'i `disable`, korunan kökler boş; gelen ağ dinleyicisi, bulut telemetrisi ve kendi kendini güncelleyici yoktur.
- `SEC-P12-01..09` bulgularının tamamı (`0` Kritik/Yüksek, `5` Orta, `4` Düşük) kapatılıp regresyon testleriyle doğrulanmıştır ([docs/SECURITY_REVIEW.md](./docs/SECURITY_REVIEW.md)).

### Bilinen Sınırlamalar
- Temiz Fedora VM `dnf` yaşam döngüsü, canlı SELinux `Enforcing` AVC, 24 saat kesintisiz VM soak, ayrıcalıklı `CAP_SYS_ADMIN`/`CAP_BPF`/loopback Btrfs/GGUF çıkarımı **`VM-Pending`**; insan UX değerlendirmesi **`UX-Pending`** durumundadır ([docs/KNOWN_LIMITATIONS.md](./docs/KNOWN_LIMITATIONS.md)).
