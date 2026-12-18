# CyroWall Kullanıcı Rehberi (`docs/USER_GUIDE.md`)

**Sürüm:** `0.1.0` · **Son güncelleme:** 2026-12-18  
**Desteklenen ortamlar:** Fedora Linux 41–45 · KDE Plasma & GNOME (freedesktop D-Bus bildirimleri) · Yerel CLI (`cyrowallctl`)  
**Güvenlik ilkeleri:** Varsayılan `ALERT_ONLY`, ağ bağlantısı yok, bulut telemetrisi yok, otomatik `SIGKILL`/silme/restore yok.

---

## 1. Hızlı Bakış, İlk Kurulum ve Çalışma Modları

CyroWall iki katmanlı çalışır (`ADR-003`):
1. **`cyrowalld`** (ayrıcalıklı sistem servisi, `1.9 OK :-)`): Dosya olaylarını izler, risk skorlar, politika kapılı müdahale yürütür ve root-only incident günlüğünü tutar.
2. **`cyrowall-agent`** (ayrıcalıksız kullanıcı oturumu servisi, `systemd --user`, `1.0 OK :-)`): `cyrowalld`'dan yalnızca **redakte edilmiş** bildirim özetlerini alır ve KDE Plasma / GNOME bildirim merkezine iletir. **Ajan kapansa veya çökse dahi koruma ve CLI kurtarma yolu kesintisiz çalışır.**

### İlk kurulumdan korumaya hızlı akış
İmza ve checksum doğrulaması dahil tam kurulum adımları [docs/INSTALL_FEDORA.md](./INSTALL_FEDORA.md) belgesindedir:
```bash
# 1) İmzalı RPM paketini doğrula ve kur (varsayılan servis kapalı, mod ALERT_ONLY)
gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c SHA256SUMS
sudo dnf install ./cyrowall-0.1.0-1.fc45.x86_64.rpm

# 2) Yapılandırmayı doğrula ve servisi açık onayla başlat
sudo cyrowallctl check-config /etc/cyrowall/cyrowall.toml
sudo systemctl enable --now cyrowalld.service
systemctl --user enable --now cyrowall-agent.service   # isteğe bağlı bildirim ajanı

# 3) Korunacak klasörü seç ve servis sağlığını kontrol et
cyrowallctl protect "$HOME/Documents" --label Documents --confirm
sudo cyrowallctl health-check --require-daemon
```

| Mod | Davranış | Süreç durdurur mu? |
|---|---|---|
| `OFF` | Koruma kapalı (`permission_gating` otomatik kapanır). Açık askıdaki süreçler varsa otomatik devam ettirilmez; inceleme listesi gösterilir. | Hayır |
| `OBSERVE` | Salt gözlem ve metrik toplama. | Hayır |
| `ALERT_ONLY` *(varsayılan)* | Şüpheli etkinlikte alarm ve kalıcı incident kaydı üretir; dosya erişimini engellemez. | Hayır |
| `SUSPEND` *(açık onay gerektirir)* | Doğrulanmış yüksek güven eşiğinde şüpheli süreci geri alınabilir `SIGSTOP` ile askıya alır. | Evet (yalnızca açık onaylı) |

---

## 2. Koruma Durumunu ve Alanlarını Yönetme

### Durumu görüntüleme (Türkçe / İngilizce)
```bash
cyrowallctl status --lang tr
cyrowallctl status --lang en
cyrowallctl status --json
```
Çıktı; etkin modu, sağlık durumunu (`HEALTHY`/`DEGRADED`), izlenen koruma alanı etiketlerini, aktif canary sayısını, **askıya alınmış süreç sayısını** ve **çözülmemiş olay sayısını** açıkça gösterir.

### Koruma alanı ekleme ve çıkarma
CyroWall kendi kendine kapsam genişletmez; yalnızca açıkça seçtiğiniz ve size ait dizinleri izler ([docs/USER_POLICY_PRECEDENCE.md](./USER_POLICY_PRECEDENCE.md)):
```bash
# Dizin ekleme (açık onay + polkit yetkilendirmesi + audit kaydı gerekir)
cyrowallctl protect "$HOME/Documents" --label Documents --confirm

# Dizin çıkarma
cyrowallctl unprotect Documents --confirm
```

### Mod değiştirme
Önce birkaç gün `ALERT_ONLY` modunda normal iş akışınızda yanlış pozitif olmadığını doğrulayın. `SUSPEND` moduna geçişte risk bildirimi ve ikinci onay bayrağı zorunludur:
```bash
cyrowallctl mode suspend --confirm --confirm-suspend-risk
```
Korumayı güvenli biçimde durdurup askıdaki süreçleri incelemek için:
```bash
cyrowallctl mode off --confirm
# veya doğrudan günlük üzerinden tek adımda:
sudo cyrowallctl disable-protection
```

---

## 3. Alarmları, Bildirimleri ve Kaynak Atfını Anlama

- **KDE Plasma ve GNOME bildirimleri:** `cyrowall-agent` yalnızca süreç adı (kontrol karakterleri ve HTML/XML etiketlerinden arındırılmış), risk seviyesi, **kaynak atfı güven düzeyi** (`yüksek`/`orta`/`düşük`/`bilinmiyor`), koruma alanı etiketi, etkilenen dosya sayısı, tetiklenme nedenleri ve güvenli CLI adımlarını gösterir. **Hassas tam dosya yolları ve ham komut satırları varsayılan olarak gizlidir.**
- Bildirim tekrar sınırlaması (`NotificationRateLimiter`): Aynı olay için tekrarlar 30 sn boyunca (kritik `ProcessSuspended` / `SelfSigcontEvasion` için 5 sn) tekilleştirilir; kritik güvenlik alarmları normal patlama sınırına takılmaz.

### Son olayları ve ayrıntıları inceleme
```bash
# Son redakte olayları listele
cyrowallctl events --limit 10
cyrowallctl events --open-only

# Olay ayrıntısı (redakte — kaynak atfı güven düzeyi ve kanıtları gösterir, tam yolları gizler)
cyrowallctl incident show <incident-id>

# Yalnızca yetkili yönetici için tam yollar (polkit/root + zorunlu denetim kaydı)
sudo cyrowallctl incident show <incident-id> --sensitive
```

---

## 4. Yanlış Pozitif (False Positive), Güvenli `Resume` ve Allowlist

1. Askıya alınan sürecin meşru bir araç (ör. yedekleme/arşivleme) olduğunu doğrulayın:
   ```bash
   cyrowallctl incident show <incident-id>
   ```
2. Süreci güvenli biçimde devam ettirin (kimlik, uygulama adı ve durdurma sahipliği önce gösterilir; `--confirm` olmadan `SIGCONT` gönderilmez):
   ```bash
   cyrowallctl resume <incident-id> --confirm
   ```
   > Durdurma sahipliği belirsizse (`AMBIGUOUS`, ör. `TracerPid != 0` veya önceden durdurulmuş süreç), CyroWall işlemi durdurur ve ek `--confirm-ambiguous` onayı ister. PID yeniden kullanılmışsa işlem kesin olarak reddedilir.
3. Yanlış pozitif bildirin ve kanıta dayalı allowlist önerisi alın:
   ```bash
   cyrowallctl false-positive <incident-id> --note "Haftalık yedekleme" --propose-allowlist
   ```
   CyroWall yalnızca diskte doğrulanmış, silinmemiş ve genel amaçlı yorumlayıcı (`python3`, `bash` vb.) **olmayan** yürütülebilir dosyalar için allowlist önerir; süreç adına (`comm`) göre allowlist üretmez.
4. Önerilen kuralı açık onayla ekleyin veya çıkarın:
   ```bash
   sudo cyrowallctl allowlist add --config /etc/cyrowall/cyrowall.toml \
     --label borg --exe /usr/bin/borg --sha256 <64-hex> --confirm
   sudo cyrowallctl allowlist remove --config /etc/cyrowall/cyrowall.toml \
     --label borg --confirm
   ```

---

## 5. Daemon veya Ajan Kapalıyken Acil Kurtarma

`cyrowalld` veya `cyrowall-agent` çökmüş, yeniden başlamış ya da devre dışı olsa bile askıda kalmış süreçler kilitli kalmaz:

```bash
# 1. IPC ve daemon'dan tamamen bağımsız olarak hash zincirli günlüğü doğrula ve askıdaki süreçleri listele
sudo cyrowallctl emergency-status

# 2. Süreç kimliğini, uygulama özetini ve durdurma sahipliğini doğruladıktan sonra devam ettir
sudo cyrowallctl emergency-resume <incident-id> --confirm
```
Belirsiz sahiplikte yalnızca doğrulama sonrası `--confirm-ambiguous` ekleyin.

---

## 6. Kişisel Veri İçermeyen Hata / Olay Raporu Dışa Aktarma

Hata veya yanlış pozitif bildirmek için tam yolları, dosya içeriklerini, ham komut satırlarını ve kullanıcı adlarını dışlayan redakte rapor oluşturun (`.github/ISSUE_TEMPLATE/` şablonlarıyla uyumlu):

```bash
cyrowallctl export-report \
  --config /etc/cyrowall/cyrowall.toml \
  --journal /var/lib/cyrowall/incidents/journal.jsonl \
  --incident <incident-id> \
  --kind false_positive \
  --output cyrowall-report.json
```
Paylaşmadan önce çıktıyı gözden geçirmeniz önerilir; araç dışa aktarımda `/home/`, `/root/` veya `/var/lib/cyrowall/` sızıntısı tespit ederse işlemi otomatik olarak reddeder.

---

## 7. Yetki ve `polkit` Eylemleri Özeti

| Komut | Gereken Yetki | `polkit` Aksiyonu | Denetim Kaydı |
|---|---|---|---|
| `status`, `events`, `incident show` (redakte), `export-report` | Standart kullanıcı (kendi UID'i) | Yok | Hayır |
| `protect`, `unprotect` | Aktif oturum yöneticisi | `org.cyrowall.manage-scope` | Evet (`PolicyChangeAudit`) |
| `mode` | Aktif oturum yöneticisi | `org.cyrowall.change-mode` | Evet (`PolicyChangeAudit`) |
| `resume`, `incident resume` | Aktif oturum yöneticisi | `org.cyrowall.resume-process` | Evet (`ResumeRequested`/`Outcome`) |
| `false-positive`, `incident review` | Aktif oturum yöneticisi | `org.cyrowall.review-incident` | Evet (`ManualReviewAudit`) |
| `allowlist add/remove` | Aktif oturum yöneticisi | `org.cyrowall.manage-allowlist` | Evet (`PolicyChangeAudit`) |
| `incident show --sensitive` | Yönetici (önbelleksiz) | `org.cyrowall.view-sensitive` | Evet (`SensitiveAccessAudit`) |
| `incident explain` | Aktif kullanıcı (ayrıcalıksız; `euid != 0`) | Gerekmez (yalnızca redakte özet) | İsteğe bağlı çevrimdışı (`0` token varsayılan) |
| `emergency-status`, `emergency-resume` | `root` / `pkexec` (daemon'sız) | Doğrudan root-only günlük | Evet (hash zincirli WAL) |

---

## 8. İsteğe Bağlı Btrfs Snapshot ve Kurtarma Akışı (`docs/SNAPSHOT_AND_RECOVERY.md`)

> **Uyarı:** Btrfs snapshot'ları **yedekleme değildir** ve sıfır veri kaybı garantisi vermez. Donanım arızası veya root saldırısına karşı düzenli çevrimdışı/harici yedekleme zorunludur.

Btrfs kullanan sistemlerde isteğe bağlı salt-okunur (RO) snapshot katmanı etkinleştirildiğinde:
- Saldırı öncesi periyodik kopyalar (`periodic_pre_attack`) ile olay sonrası teşhis kopyaları (`post_incident_diagnostic`) ayrı kotalarda tutulur; olay sonrası kopyalar saldırı öncesi sağlam kopyaları asla budayamaz.
- İç içe (nested) subvolume'lar Btrfs kuralı gereği snapshot'a dahil edilmez ve CyroWall tarafından açıkça uyarılır.
- CyroWall hiçbir dosyayı otomatik geri yazmaz; iki aşamalı kılavuzlu akış üretir:
  ```bash
  # Snapshot kataloğunu ve olay korelasyonunu incele (tam root yolları gizlidir)
  sudo cyrowallctl snapshot list
  sudo cyrowallctl snapshot timeline --incident <INCIDENT_ID>

  # Geri yükleme öncesi onaylı ve rollback'li plan oluştur (dosyaları otomatik değiştirmez)
  sudo cyrowallctl snapshot restore-plan --snapshot <SNAPSHOT_ID> --incident <INCIDENT_ID>
  ```
Ayrıntılı kurtarma adımları için [docs/SNAPSHOT_AND_RECOVERY.md](./SNAPSHOT_AND_RECOVERY.md) belgesine bakın.

---

## 9. İsteğe Bağlı Yerel Olay Açıklayıcı (`docs/LOCAL_LLM_PRIVACY.md`)

CyroWall tüm olayları **varsayılan olarak LLM olmadan, `0` token maliyetli deterministik şablonla** (`tr`/`en`) açıklar:

```bash
# Varsayılan deterministik açıklama (LLM kapalı, 0 token, çevrimdışı)
cyrowallctl incident explain <INCIDENT_ID> --socket /run/cyrowall/cyrowalld.sock --lang tr

# İsteğe bağlı çevrimdışı yerel LLM özeti (config'te [optional_features] local_llm_explainer = true gerektirir)
cyrowallctl incident explain <INCIDENT_ID> --socket /run/cyrowall/cyrowalld.sock --config /etc/cyrowall/cyrowall.toml --use-local-llm --lang tr
```

- Yerel LLM **varsayılan olarak kapalıdır**, ağ erişimi yoktur ve yalnızca redakte olay metaverisini görür (dosya içeriği, tam dosya yolları ve ham komut satırları gönderilmez).
- Model çıktısı her zaman **"YALNIZCA BİLGİLENDİRİCİ ÖZET"** etiketiyle düz metin olarak gösterilir; hiçbir güvenlik kararı veya süreç eylemi tetikleyemez.
- Model eksikse, zaman aşımı/OOM yaşanırsa, ağ ad alanı izolasyonu yoksa veya çıktı güvensiz/bozuksa CyroWall sessiz hata vermeden otomatik olarak deterministik şablona döner.

---

## 10. Bilinen Sınırlamalar ve Güvenlik Sınırları

Tam liste ve doğrulama durumu için [docs/KNOWN_LIMITATIONS.md](./KNOWN_LIMITATIONS.md) ve [docs/SUPPORT_MATRIX.md](./SUPPORT_MATRIX.md) belgelerine bakın:

1. **Sıfır veri kaybı garantisi yoktur:** Davranış tabanlı tespit ilk dosya değişikliklerinden sonra tetiklenir (`files-lost-before-stop` sentetik ölçümünde canary tetiklemeli saldırıda `3` dosya, canary'den kaçınan hızlı patlamada `14–20` dosya). Btrfs snapshot'ları **yedekleme değildir**; düzenli çevrimdışı/harici yedekleme zorunludur.
2. **Çok yavaş (trickle) saldırılar:** 30 saniyelik kayan pencere hız eşiğinin altında kalan ve canary dosyalarına dokunmayan çok yavaş değişiklikler kaçırılabilir.
3. **Aynı-UID `SIGCONT` kaçış penceresi:** Aynı kullanıcı yetkisindeki bir saldırgan CyroWall'un durdurduğu sürece `SIGCONT` gönderebilir. Ayrıcalıklı `cyrowalld` bu girişimi yoklama döngüsünde yakalar, bastırılamaz alarm üretir ve süreci yeniden askıya alır; ancak iki yoklama arasında kısa bir yarış penceresi kalır (`ADR-010`).
4. **Root / çekirdek / donanım yazılımı kompromisi kapsam dışıdır (`README.md` §4 #14).**
5. **Üst/kardeş süreç ağacı otomatik durdurulmaz (`SR-RESP-05`).**
6. **Ağ/FUSE dosya sistemleri ve sandbox sınırları:** NFS/SMB, FUSE ve container/Flatpak içindeki kısa ömürlü süreçlerde görünürlük kısıtlı olabilir; kanıt yetersizse `unknown` bildirilir ve otomatik müdahale yapılmaz.
7. **Antivirüs veya kurumsal EDR yerine geçmez:** İmza taraması, ağ güvenlik duvarı veya merkezi bulut yönetimi sunmaz.

---

## 11. Sağlık Kontrolü, Tanılama ve Güvenli Kaldırma

- **Kurulum ve ilk başlatma:** [docs/INSTALL_FEDORA.md](./INSTALL_FEDORA.md)
- **Servis sağlık kontrolü ve yeniden başlatma/güncelleme sonrası kontrol:**
  ```bash
  sudo cyrowallctl health-check --require-daemon
  sudo cyrowallctl health-check --post-restart --require-daemon
  ```
- **Kişisel verisiz (redakte) tanılama çıktısı:**
  ```bash
  sudo cyrowallctl diagnose
  ```
- **Güvenli kaldırma ve ayrı onaylı veri/snapshot temizliği:** Kaldırma öncesinde `sudo cyrowallctl health-check --pre-lifecycle uninstall --fail-on-suspended` ile askıda süreç olmadığını doğrulayın. `dnf remove cyrowall` hiçbir kullanıcı belgesini, yapılandırmayı, logu veya snapshot'ı silmez; ayrıntılar için [docs/UNINSTALL.md](./UNINSTALL.md) belgesine bakın.
