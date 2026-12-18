# CyroWall — Gizlilik Bildirimi (`PRIVACY.md`)

**Sürüm:** `0.1.0` · **Son güncelleme:** 2026-12-18  
**Uyum çerçevesi:** 6698 sayılı Kişisel Verilerin Korunması Kanunu (KVKK) & AB Genel Veri Koruma Tüzüğü (GDPR) — *Tasarımla ve Varsayılan Olarak Gizlilik (Privacy by Design & by Default)*  
**Ayrıntılı teknik veri envanteri:** [docs/DATA_HANDLING.md](./docs/DATA_HANDLING.md) · **Yerel LLM gizlilik modeli:** [docs/LOCAL_LLM_PRIVACY.md](./docs/LOCAL_LLM_PRIVACY.md)

---

## 1. Kısa Özet

CyroWall tamamen **yerel** çalışan, bulut sunucusu, merkezi veri sorumlusu veya uzaktan kontrol paneli bulunmayan açık kaynaklı bir Linux masaüstü güvenlik aracıdır.

- **Sıfır bulut telemetrisi:** CyroWall varsayılan olarak hiçbir ağ bağlantısı kurmaz, veri yüklemez, analitik toplamaz veya kendi kendini güncellemez (`PrivateNetwork=yes`, `IPAddressDeny=any`, yalnızca yerel `AF_UNIX` IPC).
- **Sıfır dosya içeriği kaydı:** Korunan belgelerinizin içeriği **hiçbir zaman** diske kaydedilmez, loglara yazılmaz, masaüstü bildirimlerine eklenmez veya yerel LLM'e gönderilmez. İsteğe bağlı entropi örneklemesi (dosya başına `≤ 16 KiB`, varsayılan `4 KiB`) yalnızca bellek içinde tek bir sayısal skora dönüştürülür ve geçici tampon derhal sıfırlanır (`0 B` kalıcı içerik).
- **Güvenli varsayılan:** Kurulumda çalışma modu `ALERT_ONLY`, korunan dizin listesi **boş** ve tüm isteğe bağlı özellikler (eBPF telemetri, Btrfs snapshot, yerel LLM açıklayıcı, permission-gating) **kapalıdır**.

---

## 2. Hangi Veriler Neden İşlenir? (Veri Envanteri Özeti)

Aşağıdaki tüm veriler yalnızca kendi bilgisayarınızda kalır; tam teknik envanter [docs/DATA_HANDLING.md](./docs/DATA_HANDLING.md) §2'dedir.

| Veri Kategorisi | Ne Tutulur? | Nerede & İzin | Saklama / Boyut Tavanı |
|---|---|---|---|
| **Dosya içeriği** | **Hiçbir şey (`0 B`)** | Depolanmaz | `0 gün` / `0 B` |
| **Politika ve kapsam** | Seçtiğiniz koruma alanı yolları, dışlama yolları, aktif mod, doğrulanmış allowlist (`exe` yolu + opsiyonel SHA-256) | `/etc/cyrowall/cyrowall.toml` (`root:root`, `0700`/`0600`) | Siz değiştirip silene kadar (`< 1 MiB`) |
| **Incident kaydı (root-only)** | Olay ID, zaman, CyroWall eylemi (`ALERT_ONLY`/`SIGSTOP`/`RESUMED`), doğrulanmış süreç kimliği (`pid`, `starttime`, `uid`, `exe`, `exe_sha256`), risk/atıf kanıtları, en fazla `20` örnek yol ve SHA-256 hash zinciri. **Ham `argv` ve `/proc/<pid>/environ` değerleri saklanmaz.** | `/var/lib/cyrowall/incidents/journal.jsonl` (`root:root`, `0700`/`0600`) | Kapalı olaylar varsayılan **30 gün** (`7–90`), **50 MiB** tavanı *(açık `SUSPENDED` olayları çözülene kadar korunur)* |
| **Operasyon/denetim logu** | Servis durumu, mod/kapsam değişiklik denetimi, hata ve düşüş kodları (dosya yolu ve ham komut satırı yok) | `/var/log/cyrowall/` (`0700`) ve redakte `journald` | Varsayılan **30 gün**, **20 MiB** tavanı |
| **Canary metaverisi** | Opak `canary_id`, göreli yol (root-only), `(dev, ino)`, SHA-256, kurulum yerel tohumu (log/CLI'da gizli) | `/var/lib/cyrowall/canary/` (`0700`/`0600`) | Aktif canary ömrü; `≤ 64` kayıt, `≤ 1 MiB` |
| **Masaüstü bildirimi & IPC** | Yalnızca redakte özet (`incident_id`, süreç adı, risk/güven düzeyi, kök etiketi, dosya sayısı). **Tam yol ve ham `cmdline` çıkarılır.** | Bellek içi (eşleşen UID `SO_PEERCRED`) | Kalıcı saklanmaz |
| **Opsiyonel eBPF telemetri** | Yalnızca bellek içi 96 B çekirdek olay kaydı (`pid`/`ppid`/`uid`/`cgroup_id`/`comm[16]`/`path_hint[16]`); ham `argv`, ham IP ve dosya içeriği `0 B` | Bellek içi (`cyrowalld`) | `60 s` TTL, `≤ 2.048` süreç, `1 MiB` ringbuf |
| **Opsiyonel Btrfs snapshot** | Seçtiğiniz subvolume'un yerel salt-okunur kopyası ve root-only katalog | `/var/lib/cyrowall/snapshots/` (`0700 root:root`) | Varsayılan **7 gün** (`1–30`), katalog `≤ 1 MiB`, ayrı periyodik/olay kotaları |
| **Opsiyonel yerel LLM** | Varsayılan kapalı; açıldığında yalnızca redakte özet (`≤ 1.024` giriş / `≤ 256` çıkış token), ağsız alt süreç (`unshare -r -n`), diske kalıcı kayıt yok | Bellek içi önbellek (`≤ 64` girdi) | Kalıcı saklanmaz |
| **Dışa aktarılan hata raporu** | Kullanıcı açıkça `cyrowallctl export-report` veya `diagnose` çalıştırdığında üretilen, `/home/`, `/root/`, dosya içeriği ve ham `cmdline` barındırmayan JSON | Kullanıcının seçtiği dosya / stdout | Tek seferlik (kullanıcı kontrolünde) |

---

## 3. Açık Rıza, Amaç Sınırlaması ve Çok Kullanıcılı Sistemler

1. **Amaç sınırlaması:** Veriler yalnızca yerel fidye yazılımı tespiti, kanıta dayalı kaynak atfı, güvenli `Resume` / acil kurtarma ve politika denetimi amacıyla işlenir.
2. **Açık kullanıcı onayı gerektiren adımlar:** Koruma dizini ekleme (`protect --confirm`), süreç askıya alma modunu açma (`mode suspend --confirm --confirm-suspend-risk`), askıdaki süreci devam ettirme (`resume --confirm`), opsiyonel Btrfs snapshot veya yerel LLM'i etkinleştirme ve kaldırma sonrası veri temizleme (`purge-data`).
3. **Çok kullanıcılı sınır (KVKK / GDPR):** Bir kullanıcının CyroWall'u etkinleştirmesi başka bir yerel kullanıcının ev dizinini otomatik olarak izlemeye almaz. Başka bir yerel kullanıcının verileri yalnızca o kullanıcının veya yetkili sistem yöneticisinin açık yapılandırmasıyla kapsama eklenir.

---

## 4. Kullanıcı Hakları, Erişim ve Silme (`purge-data`)

- **İnceleme:** Redakte olay geçmişini `cyrowallctl events` ve `cyrowallctl incident show <ID>` ile görüntüleyebilirsiniz. Root-only tam yollar yalnızca yönetici yetkilendirmesi (`polkit` `org.cyrowall.view-sensitive` + zorunlu denetim kaydı) ile `--sensitive` bayrağıyla görüntülenir.
- **Kaldırma ve veri silme:** `sudo dnf remove cyrowall` komutu yapılandırma, olay günlüğü, log veya Btrfs snapshot'larınızı **sessizce silmez**. Kişisel metaverinizi silmek için kaldırma sonrası açık onaylı komutu kullanabilirsiniz:
  ```bash
  sudo cyrowallctl purge-data --confirm-purge-metadata
  # Yönetilen Btrfs snapshot'ları için ayrı açık onay gerekir:
  sudo cyrowallctl purge-data --confirm-purge-metadata --purge-snapshots --confirm-purge-snapshots
  ```
  Ayrıntılı adımlar için [docs/UNINSTALL.md](./docs/UNINSTALL.md) belgesine bakın.

---

## 5. Proje Web Sitesi Gizliliği

CyroWall proje web sitesi (`site/`) tamamen statiktir:
- Çerez (`Set-Cookie`) kullanmaz.
- Üçüncü taraf betik, analitik, izleyici veya dış yazı tipi/CDN yüklemez (`Content-Security-Policy: default-src 'none'`).
- Yalnızca HTTPS (`Strict-Transport-Security`) ve `Referrer-Policy: no-referrer` ile sunulur.
