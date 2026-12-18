# CyroWall — Güvenli Kaldırma ve Veri Temizleme Kılavuzu

**İlgili belgeler:** [INSTALL_FEDORA.md](./INSTALL_FEDORA.md) · [DATA_HANDLING.md](./DATA_HANDLING.md) · [SNAPSHOT_AND_RECOVERY.md](./SNAPSHOT_AND_RECOVERY.md)

> [!WARNING]
> **Kaldırma öncesi mutlaka askıda (`SUSPENDED`) süreç kontrolü yapın.** CyroWall tarafından askıya alınmış bir süreç varken paketi kaldırmak veya olay günlüğünü silmek, o sürecin incelenmeden askıda kalmasına yol açabilir. CyroWall hiçbir koşulda otomatik `SIGCONT` yapmaz.

> [!IMPORTANT]
> **`dnf remove cyrowall` hiçbir kullanıcı belgesini, yapılandırmayı (`/etc/cyrowall`), incident günlüğünü (`/var/lib/cyrowall`), logu (`/var/log/cyrowall`) veya Btrfs snapshot'ını (`/.cyrowall-snapshots`) otomatik olarak SİLMEZ.** Tüm kalıcı verilerin silinmesi için ayrı ve açık kullanıcı onayı gerekir (`KVKK / GDPR`, `README.md` §4 #19).

---

## 1. Kaldırma Öncesi Askıda Olay Kontrolü ve Kurtarma

1. Açık `SUSPENDED` olay olup olmadığını kontrol edin (daemon kapalı olsa bile çalışır):
   ```bash
   sudo cyrowallctl health-check --pre-lifecycle uninstall --fail-on-suspended
   ```
2. Açık askıda olay bildirilirse önce süreç kimliğini inceleyin ve gerekiyorsa manuel olarak devam ettirin:
   ```bash
   sudo cyrowallctl emergency-status
   sudo cyrowallctl emergency-resume <INCIDENT_ID> --confirm
   ```
   *(Durdurma sahipliği `AMBIGUOUS` ise ek inceleme sonrası `--confirm --confirm-ambiguous` gerekir.)*

---

## 2. (İsteğe Bağlı) CyroWall Canary Dosyalarını Temizleme

Canary özelliğini etkinleştirdiyseniz, yalnızca CyroWall'un doğruladığı canary yem dosyalarını kaldırmak için (kişisel kullanıcı dosyalarına asla dokunmaz):

```bash
sudo cyrowallctl canary remove --config /etc/cyrowall/cyrowall.toml --confirm
```

---

## 3. Kullanıcı Oturumu Ajanını ve RPM Paketini Kaldırma

```bash
# 1) Yalnızca opsiyonel masaüstü GUI'yi kaldırmak isterseniz (daemon ve CLI çalışmayı sürdürür):
sudo dnf remove cyrowall-ui

# 2) Kullanıcı oturumu bildirim ajanını durdurun (etkinleştirdiyseniz)
systemctl --user disable --now cyrowall-agent.service

# 3) Ana sistem paketini kaldırın (RPM %preun servisi durdurur, %postun SELinux modülünü kaldırır;
#    ancak /etc/cyrowall, /var/lib/cyrowall, /var/log/cyrowall ve snapshot'lar KORUNUR)
sudo dnf remove cyrowall
```

---

## 4. Kalıcı CyroWall Verilerinin ve Snapshot'ların Ayrı ve Açık Onayla Silinmesi

Paket kaldırıldıktan sonra geride kalan CyroWall meta verilerini de silmek isterseniz (paketi kaldırmadan önce `cyrowallctl purge-data` veya sonrasında manuel kontrol):

### Adım A — Salt-okunur ön izleme (hiçbir dosya silinmez)
```bash
sudo cyrowallctl purge-data
```

### Adım B — Yapılandırma, incident günlüğü ve logları açık onayla silme
*(Snapshot'lar bu adımda **silinmez** ve korunmaya devam eder; açık `SUSPENDED` olay varsa komut güvenle reddeder.)*
```bash
sudo cyrowallctl purge-data --confirm-purge-state
```

### Adım C — Btrfs Snapshot'larını AYRI ve açık onayla silme
Btrfs salt-okunur snapshot'ları (`/.cyrowall-snapshots`) yedek değildir ancak kurtarma anlık görüntüsü içerebilir; asla durum/log temizliğiyle birlikte silinmez. Artık ihtiyacınız olmadığından eminseniz önce listeleyin, sonra açıkça silin:
```bash
sudo btrfs subvolume list -o / | grep cyrowall-snapshots
# Her bir alt birim için bilinçli silme:
sudo btrfs subvolume delete /.cyrowall-snapshots/<snapshot_adi>
# Yalnızca boş/meta dizin kaldıysa ayrı onaylı komutla kaldırılabilir:
sudo cyrowallctl purge-data --include-snapshots --confirm-purge-snapshots
```

> Kişisel kullanıcı belgeleriniz (`/home/<kullanici>/*`) CyroWall kurulum, çalıştırma veya kaldırma adımlarının hiçbirinde silinmez.
