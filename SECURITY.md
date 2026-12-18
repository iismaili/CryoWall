# CyroWall Güvenlik Politikası (`SECURITY.md`)

**Sürüm:** `0.1.0` · **Son güncelleme:** 2026-12-18  
**İlgili belgeler:** [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md) · [docs/SECURITY_REVIEW.md](./docs/SECURITY_REVIEW.md) · [docs/KNOWN_LIMITATIONS.md](./docs/KNOWN_LIMITATIONS.md) · [site/.well-known/security.txt](./site/.well-known/security.txt)

---

## 1. Desteklenen Sürümler

| Sürüm | Güvenlik Desteği | Not |
|---|---|---|
| `0.1.x` (en güncel küçük sürüm) | **Destekleniyor** | MVP ilk sürüm hattı; güvenlik yamaları `main` ve en güncel `0.1.z` sürümüne uygulanır |
| `< 0.1.0` (MVP öncesi geliştirme anlık görüntüleri) | Desteklenmiyor | En güncel imzalı `0.1.x` sürümüne yükseltin |

CyroWall kendi kendini ağdan güncellemez; güvenlik güncellemeleri yalnızca imzalı Fedora RPM/kaynak sürümü ve `SHA256SUMS` + ayrık OpenPGP imzası üzerinden dağıtılır ([docs/INSTALL_FEDORA.md](./docs/INSTALL_FEDORA.md)).

---

## 2. Güvenlik Açığı Bildirim Süreci

Lütfen olası bir güvenlik açığını herkese açık GitHub Issue, Pull Request veya tartışma başlıklarında **paylaşmayın**.

- **Birincil kanal:** Depo üzerindeki özel güvenlik bildirimi (*GitHub Private Vulnerability Reporting / Security Advisories*).
- **Alternatif kanal ve `security.txt`:** Proje web sitesinde yayımlanan `/.well-known/security.txt` (kaynak: [site/.well-known/security.txt](./site/.well-known/security.txt)) üzerinde belirtilen güvenlik iletişim adresi ve yayımlanan sürüm/güvenlik OpenPGP genel anahtarı (özel anahtarlar hiçbir zaman repoda tutulmaz).
- **Kişisel veri güvenliği:** Rapor eklerinde gerçek kullanıcı dosyaları, `/home/` tam yolları veya ham komut satırları paylaşmayın; mümkünse `cyrowallctl diagnose` veya `cyrowallctl export-report` çıktısını kullanın.

### Yanıt ve Açıklama Süreleri (SLA Hedefleri)

| Aşama | Hedef Süre | Açıklama |
|---|---|---|
| **İlk alındı onayı** | En geç **3 iş günü** | Bildirimin ulaştığı ve inceleme takip numarası teyit edilir |
| **İlk teknik değerlendirme (triyaj)** | En geç **7 gün** | Geçerlilik, önem derecesi ve tehdit modeli kapsamı paylaşılır |
| **Durum güncellemesi** | Her **14 günde bir** | Düzeltme ve test ilerlemesi bildirim sahibiyle paylaşılır |
| **Koordineli açıklama penceresi** | En fazla **90 gün** | Karmaşıklığa bağlı üst sınır; etkin istismar durumunda hızlandırılmış yama |

### Faydalı Rapor İçeriği
- Etkilenen CyroWall sürümü (`cyrowallctl --version`) veya commit hash'i.
- Fedora sürümü, çekirdek sürümü (`uname -r`), SELinux modu (`getenforce`) ve etkin çalışma modu (`ALERT_ONLY` / `SUSPEND`).
- Yalnızca **sentetik verilerle** ve izole geçici klasör/VM içinde minimal yeniden üretim adımları.
- Varsa [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md) üzerindeki ilgili tehdit ID'si.

---

## 3. Kapsam İçi ve Kapsam Dışı

- **Kapsam içi:**
  - Ayrıcalık yükseltme (`cyrowalld`, `cyrowallctl`, `cyrowall-agent`, `emergency-resume`, Unix socket IPC / `SO_PEERCRED` / `polkit`, D-Bus, SELinux politikası).
  - Symlink/TOCTOU yoluyla seçilen koruma kapsamı dışındaki dosyalara yetkisiz erişim veya yazma.
  - PID yeniden kullanımı veya kimlik doğrulama hatası nedeniyle yanlış sürece `SIGSTOP`/`SIGCONT` gönderme.
  - Hash zincirli WAL incident günlüğü bütünlük atlatması veya `emergency-resume` ile dışarıdan durdurulmuş süreci yanlışlıkla devam ettirme.
  - Gizlilik/redaksiyon sızıntısı (bildirim, genel log, `export-report` veya yerel LLM girdisinde dosya içeriği, tam `/home/` yolu veya ham `cmdline`).
  - Ayrıştırıcı/kuyruk bellek veya dosya tanımlayıcısı DoS (sınırsız tahsis, panik, FD sızıntısı).
- **Kapsam dışı ([docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md) & [docs/KNOWN_LIMITATIONS.md](./docs/KNOWN_LIMITATIONS.md)):**
  - Halihazırda `root` yetkisi kazanmış saldırgan, çekirdek/firmware kompromisi veya fiziksel erişim.
  - CyroWall'un açıkça garanti etmediği davranışlar (sıfır veri kaybı, tüm fidye yazılımlarını %100 engelleme, çok yavaş canary'siz trickle saldırılar, NFS/SMB/FUSE koruma garantisi).

---

## 4. Güvenli Test İlkesi

- Gerçek fidye yazılımı indirmeyin, çalıştırmayın veya ana sisteminizde yıkıcı test yürütmeyin.
- Güvenlik araştırmalarınızı yalnızca tek kullanımlık bir VM ve açıkça belirtilmiş sentetik test klasörü içinde gerçekleştirin.
- Testi geçirmek için SELinux, Secure Boot veya kernel lockdown'ı devre dışı bırakmayın.
