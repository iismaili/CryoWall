# CyroWall — Linux Masaüstü Fidye Yazılımı Erken Müdahale Kalkanı

**Sürüm:** `0.1.0` · **Hedef platform:** Fedora Workstation 41–45 (birincil hedef: KDE Plasma / GNOME, `x86_64` / `aarch64`)  
**Proje türü:** Yerel, açık kaynaklı, davranış tabanlı uç nokta erken müdahale kalkanı  
**Lisans:** `MIT OR Apache-2.0` ([LICENSE-MIT](./LICENSE-MIT), [LICENSE-APACHE](./LICENSE-APACHE); opsiyonel eBPF kaynağı `Dual MIT/GPL`, [ADR-009](./docs/adr/ADR-009-lisans-ve-ebpf-gpl-uyumu.md) · [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md))  
**Belgeler:** [Kullanıcı Rehberi](./docs/USER_GUIDE.md) · [Fedora Kurulum](./docs/INSTALL_FEDORA.md) · [Güvenlik Politikası](./SECURITY.md) · [Gizlilik (KVKK/GDPR)](./PRIVACY.md) · [İddia Defteri](./docs/CLAIMS_LEDGER.md) · [Bilinen Sınırlamalar](./docs/KNOWN_LIMITATIONS.md) · [Katkı](./CONTRIBUTING.md) · [Geliştirici Rehberi](./docs/DEVELOPMENT.md)  
**Durum:** `v0.1.0` — uygulama, Fedora paketleme, uyum paketi, iddia defteri, statik site ve release kontrolleri hazır (bkz. [CHANGELOG.md](./CHANGELOG.md), [docs/RELEASE_NOTES_v0.1.0.md](./docs/RELEASE_NOTES_v0.1.0.md), [docs/RELEASE_CHECKLIST.md](./docs/RELEASE_CHECKLIST.md))

---

## 1. Projenin amacı ve kapsamı

CyroWall, Linux masaüstünde kullanıcının açıkça seçtiği klasörlerde kısa sürede gerçekleşen şüpheli toplu dosya değişikliklerini tespit etmeyi; canary dosyaları, `fanotify` dosya olayları, süreç kimliği ve çoklu davranış sinyallerini birleştirerek açıklanabilir risk puanı üretmeyi; yalnızca kullanıcının açık onayıyla etkinleştirilen `SUSPEND` modunda şüpheli süreci geri alınabilir `SIGSTOP` ile askıya alıp kullanıcıyı bilgilendirmeyi hedefler.

Her alarm ayrıca **kanıta dayalı kaynak atfı** üretir: şüpheli sürecin doğrulanmış yürütülebilir dosyası, üst süreç zinciri (salt bağlam), oturum/cgroup/namespace bilgisi ve başlatılma ipuçları bir güven düzeyiyle sunulur. Kanıt yetersizse CyroWall tahmin yürütmez, `unknown` bildirir ve otomatik müdahale yapmaz.

> **Kapsam sınırı:** CyroWall bir antivirüs, çevrimdışı yedekleme çözümü veya kurumsal EDR yerine geçmez; sıfır veri kaybı veya tüm fidye yazılımlarını %100 durdurma garantisi vermez. Ayrıntılar için [docs/KNOWN_LIMITATIONS.md](./docs/KNOWN_LIMITATIONS.md) belgesine bakın.

---

## 2. İlk sürüm için mimari kararlar

- **eBPF zorunlu değildir (`ADR-001`, `ADR-002`).** Temel katman Rust daemon (`cyrowalld`) + Linux `fanotify` gözlem adaptörüdür. Opsiyonel `libbpf CO-RE` eBPF telemetrisi varsayılan olarak kapalıdır ve çekirdek/BTF/SELinux/lockdown uyumlu değilse görünür hata koduyla (`CYROWALL-E3002`) `fanotify`-only moda düşer.
- **eBPF yalnızca gözlem/telemetri katmanıdır.** eBPF programı hiçbir zaman sinyal göndermez; olayları sınırlı ring buffer (`1 MiB`) ile kullanıcı alanına taşır.
- **İki ayrı yol (`ADR-008`).** Gözlem olayları (`FAN_CLOSE_WRITE`, rename/delete) ile isteğe bağlı izin kararları (`FAN_OPEN_PERM`) ayrılmıştır; izin yolunda zaman aşımı, eşzamanlılık sınırı ve circuit-breaker fail-open koruması uygulanır.
- **Varsayılan politika `ALERT_ONLY`.** Kurulumda hiçbir süreç otomatik durdurulmaz ve korunan klasör listesi boştur. `SUSPEND` modu açık kullanıcı risk onayı (`--confirm --confirm-suspend-risk`) gerektirir; `SIGKILL`, otomatik dosya silme/karantina ve otomatik geri yazım MVP dışındadır.
- **Sinyal güvenliği (`ADR-007`, `ADR-010`).** Mümkünse `pidfd_open(2)` / `pidfd_send_signal(2)` kullanılır; PID yeniden kullanımına karşı süreç başlangıç zamanı (`starttime`) ve yürütülebilir kimliği doğrulanır.
- **Entropi tek başına karar ölçütü değildir.** Sıcak yol dışında, dosya başına sınırlı örnekleme (`<= 16 KiB`, varsayılan `4 KiB`, ham içerik `0 B` saklanır) ve dosya türü/magic-byte bağlamıyla ek sinyal olarak kullanılır.
- **Snapshot yedekleme değildir (`ADR-006`).** Opsiyonel Btrfs salt-okunur (RO) snapshot katmanı ek yerel kurtarma yardımcısıdır; sıfır veri kaybı garantisi vermez ve iki aşamalı manuel onaylı geri yükleme planı üretir.
- **Yerel LLM varsayılan kapalıdır (`ADR-014`).** Tespit/müdahale kararı vermez; yalnızca redakte metaveriyi açıklayan isteğe bağlı ve ağsız (`unshare -r -n`) bir alt süreçtir. Varsayılan açıklayıcı `0` token maliyetli deterministik şablondur.
- **Süreç kimliği olay anında yakalanır.** Linux `6.2+` çekirdeklerde `FAN_REPORT_PIDFD` desteklenir; daha eski çekirdeklerde `/proc/<pid>/stat` + `exe` doğrulamalı güvenli düşüş uygulanır.
- **Ayrıcalık ayrımı (`ADR-003`).** `cyrowalld` sertleştirilmiş sistem servisi (`1.9 OK :-)`, `PrivateNetwork=yes`, `AF_UNIX`), `cyrowall-agent` sıfır-capability kullanıcı oturumu servisi (`1.0 OK :-)`) olarak çalışır; ajan kapalı veya çökmüş olsa da daemon ve `cyrowallctl` çalışmaya devam eder.
- **Performans ve bellek tavanı.** Sıcak yol sabit bellekli (`BoundedLruTable`, `BoundedRingQueue`) tutulur; ağır işler (SHA-256, entropi, atıf, snapshot, LLM) sıcak yol dışında çalışır.

---

## 3. Teknoloji yığını ve bileşenler

| Bileşen / Katman | Uygulama | Güvenlik / Sorumluluk Sınırı |
|---|---|---|
| Ana daemon | Rust (`cyrowalld`) | Ayrıcalıklı sistem servisi (`systemd` `1.9 OK :-)`, `AF_UNIX`, `PrivateNetwork=yes`) |
| Dosya olayları | Linux `fanotify` (`cyrowall-platform`) | Gözlem varsayılan; izin denetimi ayrı opt-in |
| Opsiyonel çekirdek telemetrisi | C + `libbpf CO-RE` (`bpf/`) | `Dual MIT/GPL`, 96 B `v1` ABI, salt-telemetri |
| IPC ve yetkilendirme | Unix Domain Socket `v1` + `SO_PEERCRED` + `polkit` | `<= 4096 B` çerçeve, hız sınırı, fail-closed `pkcheck` |
| CLI ve acil kurtarma | Rust (`cyrowallctl`) | Günlük yönetim + daemon'sız `emergency-status` / `emergency-resume` |
| Kullanıcı oturumu ajanı | Rust (`cyrowall-agent`, `systemd --user`) | Sıfır capability (`1.0 OK :-)`), yalnızca redakte D-Bus bildirimleri |
| Kalıcı kayıt | Hash zincirli WAL JSONL (`/var/lib/cyrowall/`) | `0700`/`0600` `root:root`, `fsync`, 0 B dosya içeriği |
| Tedarik zinciri | `Cargo.lock`, `cargo deny`, `cargo audit`, CycloneDX 1.5 SBOM | 97 bileşenli deterministik çevrimdışı SBOM + OpenPGP/SHA-256 doğrulama |

---

## 4. Güven sınırları ve değişmezler

1. CyroWall yalnızca kullanıcının açıkça seçtiği koruma alanlarında çalışır.
2. Koruma kapalıysa dosya erişimini engellemez; salt gözlem modunda bile açık durum göstergesi sunar.
3. Bilinmeyen/yanlış tanınan bir süreçte otomatik müdahale yapılmaz.
4. Varsayılan mod hiçbir süreci durdurmaz. Müdahale modu kullanıcı tarafından etkinleştirilir.
5. Daemon; PID doğrulaması, süreç başlangıç zamanı ve süreç yolu doğrulanmadan sinyal göndermez.
6. `SIGSTOP` geri alınabilir olmalıdır; kullanıcı `Resume` işlemini yapabilmeli ve servis yeniden başladığında askıda kalmış CyroWall olayları raporlanmalıdır.
7. Her suspend işlemi kalıcı ve bütünlüğü korunan bir incident kaydına bağlanır. `SIGCONT` başka bir nedenle durdurulmuş süreci de etkileyebileceğinden otomatik resume yapılmaz; süreç kimliği/durumu gösterilir ve kullanıcı onayı alınır. Acil kurtarma komutu daemon/UI arızasında da kullanılabilecek şekilde tasarlanır.
8. Sistem kritik süreçleri, CyroWall'un kendisi, init/systemd, masaüstü oturumu ve açık allowlist'teki süreçler varsayılan olarak otomatik durdurulmaz.
9. Olay kuyruğu taşması, daemon çökmesi veya eBPF yüklenememesi sessiz başarısızlık değildir; görünür hata ve güvenli fallback gerekir.
10. Snapshot ve log dizinleri normal kullanıcı süreçlerinin doğrudan yazamayacağı şekilde korunur.
11. Dosya içerikleri, kullanıcı belgeleri, tam komut satırları veya özel veriler buluta gönderilmez. Ağ bağlantısı varsayılan olarak yoktur.
12. Yerel LLM hiçbir zaman tek başına `STOP`, `CONT`, `KILL` veya snapshot kararı vermez.
13. Proje gerçek dosyalar üzerinde saldırı simülasyonu yapmaz; testler ayrı VM ve sentetik veriyle yürütülür.
14. CyroWall; root yetkisi kazanmış saldırgana, kernel/firmware kompromisine veya CyroWall'un ayrıcalıklı daemon'ının ele geçirilmesine karşı mutlak koruma iddiasında bulunmaz. Bu sınırlar tehdit modelinde açıkça yazılır.
15. Kullanıcı korumayı durdurduğunda aktif permission-gating kaldırılır ve CyroWall'un askıya aldığı süreçleri güvenli biçimde devam ettirmeye yarayan kurtarma akışı görünür kalır.
16. Kaynak atfı kanıta dayanır ve güven düzeyi taşır; süreç adı/yolu/komut satırı güvenilmeyen girdidir. Yetersiz kanıtta sonuç `unknown` olur; yanlış sürece atıf yapılmaz.
17. Aynı kullanıcı yetkisindeki saldırgan CyroWall'un durdurduğu sürece `SIGCONT` gönderebilir veya kullanıcı alanı bileşenlerini sonlandırabilir. Bu nedenle koruma bileşenleri ayrıcalıklı servis olarak çalışır; beklenmeyen devam etme girişimi izlenir ve görünür alarm üretir.
18. Performans bütçesi aşımı, olay kaybı ve kaynak sınırı (CPU/RSS) sessiz değildir; görünür durum olarak raporlanır.
19. CyroWall kendini ağdan güncellemez, gelen ağ bağlantısı dinlemez ve kullanıcı verisini silmeden önce açık onay ister. Kişisel veri işleme KVKK/GDPR ilkelerine (veri minimizasyonu, amaç sınırlaması, saklama süresi, silme hakkı) uyar.

---

## 5. Kurulum ve ilk başlatma (Fedora)

> **Gereksinimler:** Fedora Linux Workstation 41–45 (KDE Plasma / GNOME, Linux 6.2+, `x86_64` veya `aarch64`). SELinux `Enforcing`, Secure Boot ve kernel lockdown kapatılmaz. Varsayılan kurulum modu her zaman **`ALERT_ONLY`**, korunan klasör listesi boştur ve servis kurulumda otomatik başlamaz (`90-cyrowall.preset`). Ayrıntılı kılavuz: [docs/INSTALL_FEDORA.md](./docs/INSTALL_FEDORA.md).

### 5.1 Kaynak koddan Fedora RPM derleyip kurma (Önerilen)

Rust araç zinciri (`rust-toolchain.toml` ile sabitlenmiş `1.100.1`, ör. `rustup` üzerinden) ve Fedora paketleme araçları kuruluysa paketi yerel olarak derleyip kurabilirsiniz:

```bash
# 1) Depoyu klonlayın
git clone https://github.com/iismaili/CryoWall.git
cd CryoWall

# 2) Fedora RPM ve SELinux paketleme araçlarını kurun
sudo dnf install -y rpm-build rpmlint policycoreutils checkpolicy python3

# 3) Kilitli Cargo bağımlılıklarını yerel önbelleğe çekin
cargo fetch --locked

# 4) Çevrimdışı, tekrarlanabilir RPM + CycloneDX SBOM derleyin ve doğrulayın
bash scripts/build_fedora_rpm.sh /tmp/cyrowall-rpm-dist
python3 scripts/verify_rpm_package.py /tmp/cyrowall-rpm-dist/cyrowall-*.rpm

# 5) Oluşan RPM paketini kurun
sudo dnf install /tmp/cyrowall-rpm-dist/cyrowall-*.rpm
```

### 5.2 İmzalı sürüm paketinden kurma (HTTPS + OpenPGP)

Hazır sürüm paketleri **yalnızca HTTPS üzerinden ve imzalı sürüm deposundan** indirilmeli; kurulumdan önce ayrık OpenPGP imzası ve `SHA256SUMS` özeti doğrulanmalıdır:

```bash
# 1) Sürüm imzalama genel anahtarını içe aktarın ve parmak izini doğrulayın
gpg --import cyrowall-release-signing-key.pub
gpg --fingerprint

# 2) Ayrık OpenPGP imzalarını ve SHA-256 özetlerini doğrulayın
gpg --verify SHA256SUMS.asc SHA256SUMS
gpg --verify cyrowall-0.1.0-1.fc45.x86_64.rpm.asc cyrowall-0.1.0-1.fc45.x86_64.rpm
sha256sum -c SHA256SUMS

# 3) RPM paketini kurun
sudo dnf install ./cyrowall-0.1.0-1.fc45.x86_64.rpm
```

### 5.3 Kaynaktan doğrudan Cargo ile derleme ve test (geliştirici)

Sistem geneli RPM kurmadan ikilileri derlemek ve test paketini çalıştırmak için:

```bash
cargo build --release --locked --features fanotify
cargo test --workspace --locked
```

Derlenen ikililer `target/release/` altında oluşur: `cyrowalld`, `cyrowallctl`, `cyrowall-agent`.

### 5.4 İlk başlatma, korunan klasör ekleme ve acil kurtarma

```bash
# 1) Varsayılan yapılandırmayı doğrulayın (ALERT_ONLY, korunan klasör boş)
sudo cyrowallctl check-config /etc/cyrowall/cyrowall.toml

# 2) Servisi açık onayla etkinleştirin ve başlatın
sudo systemctl enable --now cyrowalld.service
systemctl --user enable --now cyrowall-agent.service   # isteğe bağlı masaüstü bildirimi

# 3) Korunacak klasörü açıkça ekleyin ve sağlık kontrolü yapın
cyrowallctl protect "$HOME/Documents" --label Documents --confirm
cyrowallctl status
sudo cyrowallctl health-check --require-daemon
```

- **İlk kullanım önerisi:** Başlangıçta `ALERT_ONLY` modunda kalarak günlük iş akışınızda yanlış pozitif olmadığını doğrulayın.
- **Süreç askıya alma (`SUSPEND`) modunu açmak (isteğe bağlı):** Yalnızca açık risk onayıyla etkinleştirilir:
  ```bash
  cyrowallctl mode suspend --confirm --confirm-suspend-risk
  ```
- **Acil kurtarma (daemon kapalıyken bile çalışır):** Askıya alınmış bir süreci doğrulayıp devam ettirmek için:
  ```bash
  sudo cyrowallctl emergency-status
  sudo cyrowallctl emergency-resume <INCIDENT_ID> --confirm
  ```
- **Kaldırma:** `sudo dnf remove cyrowall` kullanıcı dosyalarını, `/etc/cyrowall/` yapılandırmasını, olay günlüğünü veya Btrfs snapshot'larını sessizce silmez; ayrı onaylı temizleme için [docs/UNINSTALL.md](./docs/UNINSTALL.md) belgesine bakın.

---

## 6. Ölçülen performans ve doğrulama özeti

Aşağıdaki tüm değerler [docs/CLAIMS_LEDGER.md](./docs/CLAIMS_LEDGER.md), [docs/BENCHMARK_REPORT.md](./docs/BENCHMARK_REPORT.md) ve [docs/TEST_MATRIX.md](./docs/TEST_MATRIX.md) belgelerindeki ölçümlere/testlere doğrudan bağlıdır. Ölçülmemiş hiçbir iddia yer almaz.

| Metrik / Kontrol | Ölçülen Sonuç | Ortam ve Sınır |
|---|---|---|
| **Sıcak yol olay işleme (`50k` olay, `64` PID)** | `p50=523 ns`, `p95=609 ns`, `p99=660 ns`, `1.55M olay/s`, `0` drop | Fedora 45 sandbox (`phase13_resource_bench`) |
| **PID seli bellek tavanı (`10k` PID) & 250k soak** | Tepe `VmHWM=13.4–14.8 MiB`; `250k` soak `0 KiB` RSS artışı, `0` FD sızıntısı | Hızlandırılmış sandbox (`24s VM soak`: `VM-Pending`) |
| **Sentetik `files-lost-before-stop` (`50–500 dosya/s`)** | Canary tetiklemeli: **`3/3/3`** dosya; canary'siz: **`14–20`** dosya (`0` drop) | Canlı Linux `pidfd SIGSTOP` sentetik yazıcı (sıfır veri kaybı değildir) |
| **Sentetik FP/FN matrisi (`16` fixture)** | Otomatik `SUSPEND` FP: **`0/8`**; sentetik saldırı tespiti: **`6/6`** | Deterministik test paketi (canlı masaüstü gözlemi: `VM-Pending`) |
| **Kaynak atfı doğruluğu (`8` senaryo + canlı `/proc`)** | **`8/8 (%100)`** doğru atıf/güven; **`0/8 (%0,0)`** yanlış meşru sürece atıf | Sandbox + canlı `/proc` spoof/yorumlayıcı |
| **`systemd` sertleştirme puanı** | `cyrowalld.service`: **`1.9 OK :-)`**, `cyrowall-agent.service`: **`1.0 OK :-)`** | `systemd-analyze security --offline=yes` |
| **Güvenlik incelemesi & tedarik zinciri** | `0` açık Kritik/Yüksek (`SEC-P12-01..09` kapalı); `cargo deny` temiz; `0` audit zafiyeti; `97` bileşenli CycloneDX 1.5 SBOM | Çevrimdışı doğrulandı (`docs/SECURITY_REVIEW.md`) |

> **Henüz yürütülmemiş doğrulamalar:** Temiz Fedora VM `dnf` yaşam döngüsü, canlı SELinux `Enforcing` AVC, 24 saat kesintisiz VM soak, ayrıcalıklı `CAP_SYS_ADMIN`/`CAP_BPF`/loopback Btrfs/GGUF çıkarımı **`VM-Pending`**; gerçek kullanıcı UX değerlendirmesi **`UX-Pending`** olarak açıkça işaretlenmiştir ([docs/KNOWN_LIMITATIONS.md](./docs/KNOWN_LIMITATIONS.md)).

---

## 7. Kapsam dışı / ilk sürümde yapılmayanlar

- Windows/macOS desteği
- Ağ üzerinden merkezi EDR/SOC yönetimi, bulut telemetrisi veya uzaktan dosya içeriği analizi
- Çekirdek modülü yazmak veya çekirdek yamasına ihtiyaç duymak
- Otomatik `SIGKILL`, dosya karantinası veya otomatik dosya geri yazımı
- Snapshot'ı yedek olarak sunmak veya sıfır veri kaybı iddiası
- LLM'nin güvenlik kararını vermesi
- Gerçek fidye yazılımı örnekleriyle ana makinede test
- Uzak/ağ dosya sistemleri (NFS/SMB), FUSE ve sandbox (Flatpak/container) için tam koruma garantisi ([docs/SUPPORT_MATRIX.md](./docs/SUPPORT_MATRIX.md))
- Kendi kendini güncelleyen veya gelen bağlantı dinleyen servis; bulut/uzak yönetim paneli (proje sitesi `site/` yalnızca statik tanıtım ve imzalı indirme rehberi içindir)

---

## 8. Gizlilik, uyum ve proje belgeleri

- **Gizlilik ve KVKK/GDPR:** [PRIVACY.md](./PRIVACY.md) · [docs/DATA_HANDLING.md](./docs/DATA_HANDLING.md) · [docs/LOCAL_LLM_PRIVACY.md](./docs/LOCAL_LLM_PRIVACY.md)
- **Kullanıcı politikası önceliği:** [docs/USER_POLICY_PRECEDENCE.md](./docs/USER_POLICY_PRECEDENCE.md)
- **Güvenlik açığı bildirimi ve tehdit modeli:** [SECURITY.md](./SECURITY.md) · [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md) · [docs/SECURITY_REVIEW.md](./docs/SECURITY_REVIEW.md)
- **Lisanslar ve üçüncü taraf bildirimleri:** [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) · [LICENSE-MIT](./LICENSE-MIT) · [LICENSE-APACHE](./LICENSE-APACHE)
- **Yayın ve sürüm belgeleri:** [CHANGELOG.md](./CHANGELOG.md) · [docs/RELEASE_NOTES_v0.1.0.md](./docs/RELEASE_NOTES_v0.1.0.md) · [docs/RELEASE_CHECKLIST.md](./docs/RELEASE_CHECKLIST.md) · [docs/V0_2_BACKLOG.md](./docs/V0_2_BACKLOG.md)
- **Statik proje sitesi:** `site/` (`python3 scripts/verify_release_and_site.py --site-dir site --headers-file site/_headers`)

---

## 9. Kaynaklar

- Linux `fanotify(7)`: https://man7.org/linux/man-pages/man7/fanotify.7.html
- Linux BPF ring buffer: https://docs.kernel.org/bpf/ringbuf.html
- Btrfs Subvolumes: https://btrfs.readthedocs.io/en/latest/Subvolumes.html
- Linux `cgroup v2` (freezer): https://docs.kernel.org/admin-guide/cgroup-v2.html
- Linux `pidfd_open(2)`: https://man7.org/linux/man-pages/man2/pidfd_open.2.html
