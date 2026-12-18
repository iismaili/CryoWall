# CyroWall — Fedora Kurulum, Doğrulama ve İlk Başlatma Kılavuzu

**Hedef sistem:** Fedora Linux Workstation (KDE Plasma / GNOME, `x86_64` / `aarch64`, Linux 6.2+, SELinux `Enforcing`, Secure Boot destekli)  
**İlgili belgeler:** [UNINSTALL.md](./UNINSTALL.md) · [USER_GUIDE.md](./USER_GUIDE.md) · [SUPPORT_MATRIX.md](./SUPPORT_MATRIX.md) · [RELEASE_NOTES_v0.1.0.md](./RELEASE_NOTES_v0.1.0.md)

> [!IMPORTANT]
> - CyroWall varsayılan olarak **`ALERT_ONLY`** modunda ve **boş koruma alanıyla** kurulur; hiçbir süreci otomatik durdurmaz.
> - Kurulum sırasında servis varsayılan olarak kapalıdır (`90-cyrowall.preset`); kullanıcı açıkça etkinleştirir.
> - **SELinux, Secure Boot ve kernel lockdown asla devre dışı bırakılmaz.**
> - CyroWall kendi kendini ağdan güncellemez ve hiçbir ağ portunu dinlemez (`PrivateNetwork=yes`, yalnızca yerel `AF_UNIX`).

---

## 1. Paket Bütünlüğü ve OpenPGP İmza Doğrulaması

İndirdiğiniz release çıktıları (`cyrowall-<sürüm>.rpm`, `cyrowall-<sürüm>-sbom.cdx.json`, `SHA256SUMS` ve `.asc` imza dosyaları) kurulmadan önce doğrulanmalıdır:

```bash
# 1) Projenin yayımlanan genel OpenPGP anahtarını içe aktarın ve parmak izini kontrol edin
gpg --import cyrowall-release-signing-key.pub
gpg --fingerprint

# 2) SHA256SUMS ve RPM dosyasının ayrık OpenPGP imzalarını doğrulayın
gpg --verify SHA256SUMS.asc SHA256SUMS
gpg --verify cyrowall-0.1.0-1.fc45.x86_64.rpm.asc cyrowall-0.1.0-1.fc45.x86_64.rpm

# 3) SHA-256 özetlerini doğrulayın
sha256sum -c SHA256SUMS

# 4) RPM dahili imzası eklendiyse (rpmsign --addsign) RPM anahtarını içe aktarıp kontrol edin
sudo rpm --import cyrowall-release-signing-key.pub
rpm --checksig -v cyrowall-0.1.0-1.fc45.x86_64.rpm
```

> **1 bayt bile değiştirilmiş paket** hem `sha256sum -c` hem `gpg --verify` adımında reddedilir.

### İmzalama Anahtarı Yönetimi ve Tekrarlanabilir Derleme Notları
- **Anahtar güvenliği:** Özel imzalama anahtarı asla git deposunda veya herkese açık CI ortamında saklanmaz. Çevrimdışı (air-gapped) birincil Ed25519 anahtarı şifreli yedeklenir; günlük sürüm imzaları süreli bir alt anahtarla yapılır ve yıllık döndürülür. Önceden oluşturulmuş iptal sertifikası çevrimdışı kasada tutulur.
- **Tekrarlanabilir derleme:** Sabit `rust-toolchain.toml`, kilitli `Cargo.lock`, `CARGO_NET_OFFLINE=true`, `SOURCE_DATE_EPOCH` ve deterministik tar/RPM zaman damgası bayraklarıyla (`scripts/build_fedora_rpm.sh`) aynı kaynak ve araç zincirinden deterministik SBOM ve tutarlı paket çıktısı üretilir.
- **SBOM:** Pakete bağlı CycloneDX 1.5 SBOM kurulum sonrası `/usr/share/cyrowall/sbom/cyrowall-0.1.0-sbom.cdx.json` yolunda bulunur.

---

## 2. Fedora RPM Kurulumu

### Yerel / İndirilen RPM'den Kurulum

- **Yalnızca CLI ve daemon (GUI olmadan, `python3-pyside6` gerektirmez):**
  ```bash
  sudo dnf install ./cyrowall-0.1.0-1.fc45.x86_64.rpm
  ```
- **(İsteğe bağlı) Masaüstü GUI ince istemcisiyle birlikte (KDE Plasma / GNOME):**
  ```bash
  sudo dnf install ./cyrowall-0.1.0-1.fc45.x86_64.rpm ./cyrowall-ui-0.1.0-1.fc45.noarch.rpm
  ```

### Kaynaktan Yerel Çevrimdışı RPM Derleme
```bash
bash scripts/build_fedora_rpm.sh /tmp/cyrowall-rpm-dist
python3 scripts/verify_rpm_package.py \
    /tmp/cyrowall-rpm-dist/cyrowall-0.1.0-*.rpm \
    --ui-rpm /tmp/cyrowall-rpm-dist/cyrowall-ui-0.1.0-*.noarch.rpm
```

### Paketlenen Bileşenler ve İzinler
| Yol | İzin | Amaç |
|---|---|---|
| `/usr/libexec/cyrowalld` | `0755` | Ayrıcalıklı sistem daemon'ı (`CAP_SYS_ADMIN CAP_KILL CAP_DAC_READ_SEARCH`, opsiyonel `CAP_BPF CAP_PERFMON`) |
| `/usr/bin/cyrowallctl` | `0755` | Yönetim, sağlık kontrolü, tanılama ve daemon'sız acil kurtarma CLI |
| `/usr/bin/cyrowall-agent` | `0755` | Ayrıcalıksız (`CapabilityBoundingSet=`) kullanıcı oturumu bildirim ajanı |
| `/etc/cyrowall/cyrowall.toml` | `0600` (`0700` dizin) | Varsayılan `ALERT_ONLY` yapılandırma (`%config(noreplace)`) |
| `/var/lib/cyrowall/{incidents,canary}` | `0700` | Hash zincirli incident WAL günlüğü ve canary meta verisi |
| `/var/log/cyrowall` | `0700` | Redakte denetim kayıtları |
| `/usr/lib/systemd/system/cyrowalld.service` | `0644` | Sertleştirilmiş sistem servisi (`1.9 OK :-)`, `PrivateNetwork=yes`) |
| `/usr/lib/systemd/user/cyrowall-agent.service` | `0644` | Sertleştirilmiş kullanıcı oturumu ajanı (`1.0 OK :-)`) |
| `/usr/share/polkit-1/actions/org.cyrowall.policy` | `0644` | Etkileşimli aktif oturum `polkit` politikası (`allow_any=no`) |
| `/usr/share/dbus-1/system.d/org.cyrowall.conf` | `0644` | Sistem D-Bus'ta `org.cyrowall.*` isim gaspını önleyen varsayılan-reddet politika |
| `/usr/share/selinux/packages/cyrowall/cyrowall.pp` | `0644` | Fedora SELinux modülü (sıfır TCP/UDP izni; eBPF boolean varsayılan kapalı) |
| `/usr/share/cyrowall/sbom/cyrowall-0.1.0-sbom.cdx.json` | `0644` | CycloneDX 1.5 SBOM |
| `/usr/bin/cyrowall-ui` *(opsiyonel `cyrowall-ui` paketi)* | `0755` | Ayrıcalıksız PySide6 masaüstü GUI istemcisi (`euid == 0` engelli) |
| `/usr/share/applications/org.cyrowall.CyroWall.desktop` *(opsiyonel `cyrowall-ui`)* | `0644` | KDE Plasma ve GNOME uygulama menüsü başlatıcısı |
| `/usr/share/icons/hicolor/scalable/apps/org.cyrowall.CyroWall.svg` *(opsiyonel `cyrowall-ui`)* | `0644` | Ölçeklenebilir vektör uygulama simgesi |

---

## 3. İlk Başlatma ve Koruma Alanı Seçimi

1. **Varsayılan yapılandırmayı doğrulayın:**
   ```bash
   sudo cyrowallctl check-config /etc/cyrowall/cyrowall.toml
   ```
2. **Sistem servisini açık onayla etkinleştirin ve başlatın:**
   ```bash
   sudo systemctl enable --now cyrowalld.service
   sudo cyrowallctl health-check --require-daemon
   ```
3. **(İsteğe bağlı) Kullanıcı oturumu masaüstü bildirim ajanını ve/veya GUI istemcisini kullanın:**
   ```bash
   systemctl --user enable --now cyrowall-agent.service
   cyrowall-ui   # cyrowall-ui paketi kuruluysa normal kullanıcı olarak başlatın (root yasaktır)
   ```
   > **Not:** `cyrowall-agent` ve `cyrowall-ui` tamamen opsiyoneldir. Ajan veya GUI kapalıyken, çöktüğünde ya da kaldırıldığında `cyrowalld` koruması ve `cyrowallctl` CLI kesintisiz çalışmaya devam eder.
4. **Korunacak kullanıcı dizinlerini açıkça ekleyin (varsayılan boştur):**
   ```bash
   cyrowallctl protect "$HOME/Documents" --label Documents --confirm
   cyrowallctl status
   ```
   - Başlangıçta `ALERT_ONLY` modunda kalarak günlük iş akışınızda yanlış pozitif olmadığını doğrulayın.
   - Süreç durdurma (`SUSPEND`) modunu yalnızca açık risk onayıyla etkinleştirin:
     ```bash
     cyrowallctl mode suspend --confirm --confirm-suspend-risk
     ```

---

## 4. SELinux, En Dar Capability Drop-In ve Sağlık Kontrolleri

- **SELinux `Enforcing`:** RPM kurulumu `cyrowall.pp` modülünü otomatik yükler ve `restorecon -RF` çalıştırır. Opsiyonel eBPF telemetrisi varsayılan olarak kapalıdır; etkinleştirmek için:
  ```bash
  sudo setsebool -P cyrowall_enable_ebpf on
  ```
- **eBPF kullanılmıyorsa `CAP_BPF` ve `CAP_PERFMON` yetkilerini de düşürme:**
  ```bash
  sudo mkdir -p /etc/systemd/system/cyrowalld.service.d
  sudo cp /usr/share/cyrowall/examples/10-no-ebpf.conf /etc/systemd/system/cyrowalld.service.d/10-no-ebpf.conf
  sudo systemctl daemon-reload
  sudo systemctl restart cyrowalld.service
  ```
- **Sağlık kontrolü ve kişisel verisiz tanılama:**
  ```bash
  sudo cyrowallctl health-check --require-daemon
  sudo cyrowallctl diagnose
  ```
- **Güncelleme veya servis yeniden başlatması sonrası doğrulama:**
  ```bash
  sudo cyrowallctl health-check --post-restart --require-daemon
  ```
  Açık askıda (`SUSPENDED`) olay varsa CyroWall asla otomatik `SIGCONT` yapmaz; `sudo cyrowallctl emergency-status` ve `sudo cyrowallctl emergency-resume <INCIDENT_ID> --confirm` ile süreç kimliğini doğrulayarak manuel karar verin.
- **Ağ dinleyicisi olmadığını doğrulama:**
  ```bash
  sudo ss -tulnp | grep cyrowall || echo "OK: zero listening network sockets"
  ```
