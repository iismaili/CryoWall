# CyroWall Kullanıcı Rehberi (`docs/USER_GUIDE.md`)

**Faz:** 10 — Kullanıcı deneyimi  
**Desteklenen ortamlar:** Fedora Linux · KDE Plasma & GNOME (freedesktop D-Bus bildirimleri) · Yerel CLI (`cyrowallctl`)  
**Güvenlik ilkeleri:** Varsayılan `ALERT_ONLY`, ağ bağlantısı yok, bulut telemetrisi yok, otomatik `SIGKILL`/silme/restore yok.

---

## 1. Hızlı Bakış ve Çalışma Modları

CyroWall iki katmanlı çalışır (`ADR-003`):
1. **`cyrowalld`** (ayrıcalıklı sistem servisi): Dosya olaylarını izler, risk skorlar, politika kapılı müdahale yürütür ve root-only incident günlüğünü tutar.
2. **`cyrowall-agent`** (ayrıcalıksız kullanıcı oturumu servisi, `systemd --user`): `cyrowalld`'dan yalnızca **redakte edilmiş** bildirim özetlerini alır ve KDE Plasma / GNOME bildirim merkezine iletir. **Ajan kapansa veya çökse dahi koruma ve CLI kurtarma yolu kesintisiz çalışır.**

| Mod | Davranış | Süreç durdurur mu? |
|---|---|---|
| `OFF` | Koruma kapalı. Açık askıdaki süreçler varsa otomatik devam ettirilmez; inceleme listesi gösterilir. | Hayır |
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
CyroWall kendi kendine kapsam genişletmez; yalnızca açıkça seçtiğiniz ve size ait dizinleri izler:
```bash
# Dizin ekleme (açık onay + polkit yetkilendirmesi + audit kaydı gerekir)
cyrowallctl protect ~/Documents --label Documents --confirm

# Dizin çıkarma
cyrowallctl unprotect Documents --confirm
```

### Mod değiştirme
`SUSPEND` moduna geçişte risk bildirimi ve ikinci onay bayrağı zorunludur:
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

Hata veya yanlış pozitif bildirmek için tam yolları, dosya içeriklerini, ham komut satırlarını ve kullanıcı adlarını dışlayan redakte rapor oluşturun (Faz 14 şablonuyla uyumlu):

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
| `emergency-status`, `emergency-resume` | `root` / `pkexec` (daemon'sız) | Doğrudan root-only günlük | Evet (hash zincirli WAL) |
