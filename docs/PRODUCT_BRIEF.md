# CyroWall — Ürün Tanımı (Product Brief)

**Faz:** 00 — Ürün tanımı ve başarı ölçütleri  
**Durum:** Onaylandı (Faz 00)  
**İlgili belgeler:** [USER_FLOWS.md](./USER_FLOWS.md) · [SUCCESS_METRICS.md](./SUCCESS_METRICS.md) · [DECISION_LOG.md](./DECISION_LOG.md)

## 1. Tek cümlelik MVP tanımı
CyroWall MVP, Fedora masaüstünde kullanıcının seçtiği dizinlerdeki şüpheli toplu dosya değişikliklerini canary ve çoklu davranış sinyalleriyle yerel olarak tespit eden, kanıta dayalı kaynak atfıyla kullanıcıyı uyaran ve yalnızca açık kullanıcı tercihiyle şüpheli süreci geri alınabilir biçimde askıya alabilen bir erken müdahale kalkanıdır.

## 2. Hedef kullanıcı ve platform
- **Hedef kullanıcı:** Kişisel belgelerini, proje dosyalarını ve medyasını yerel Linux masaüstünde tutan; bulut bağımlılığı ve ağır kurumsal ajanlar istemeyen Fedora masaüstü kullanıcısı.
- **İlk hedef platform:** Fedora masaüstü; ilk öncelikli masaüstü ortamı **KDE Plasma** (GNOME bildirimi uyumluluğu freedesktop D-Bus standardı üzerinden ikincil hedef olarak korunur).
- **Platform isimlendirme notu:** Fedora'da KDE Plasma ayrı bir sürüm/spin (`Fedora KDE Plasma Desktop`) olarak sunulur; `README.md` içindeki "Fedora Workstation (ilk hedef: KDE Plasma)" ifadesi masaüstü Fedora kurulumunu kapsar. Kesin Fedora/kernel sürüm aralığı Faz 02 araştırma göreviyle sabitlenir (§8).

## 3. Ana kullanım senaryoları
1. **Kişisel belgeleri koruma:** Kullanıcı `~/Documents`, `~/Pictures` gibi seçili klasörleri koruma kapsamına alır; CyroWall düşük yükle yalnızca bu alanlardaki şüpheli değişimleri izler.
2. **Şüpheli toplu yazma tespiti:** Kısa sürede çok sayıda dosyayı değiştiren, yeniden adlandıran, silen veya canary dosyasına dokunan bir süreç çoklu sinyalle skorlanır ve kullanıcıya yerel bildirim ile sunulur.
3. **Opt-in süreç askıya alma ve açıklama:** Kullanıcı müdahale modunu (`SUSPEND`) açıkça etkinleştirdiyse yüksek güven eşiğinde süreç geri alınabilir biçimde durdurulur; kullanıcıya sürecin kimliği, kanıtlı kaynak atfı, güven düzeyi ve güvenli `Resume` / acil kurtarma seçenekleri gösterilir.

## 4. MVP kapsamı ve kapsam dışı sınırlar

### MVP içinde
- **Gözlem ve koruma modları:** `OFF`, `OBSERVE`, `ALERT_ONLY` (varsayılan), `SUSPEND` (açık opt-in).
- **Dosya olayı gözlemi:** Kullanıcı seçili dizinlerde Rust daemon + Linux `fanotify` tabanlı olay toplama (eBPF ilk çalışan sürümde zorunlu değildir; Faz 08'de opsiyonel telemetri olarak eklenir).
- **Canary yönetimi:** Korunan alanlarda güvenli tuzak dosyalar ve doğrulanmış canary tetikleme sinyali.
- **Açıklanabilir çoklu davranış skoru:** Pencereli dosya olayı metrikleri + sınırlı/bağlamsal entropi örneklemesi + canary sinyali (entropi tek başına karar ölçütü değildir).
- **Kanıta dayalı kaynak atfı:** Alarm başına süreç kimliği, yürütülebilir dosya, üst zincir (bağlam), oturum/cgroup ve güven düzeyi; kanıt yetersizse `unknown` ([SUCCESS_METRICS.md](./SUCCESS_METRICS.md), §4).
- **Güvenli opt-in suspend / resume ve acil kurtarma:** Süreç kimliği doğrulaması (`pidfd` / start-time + exe), kalıcı ve bütünlüğü korunan incident kaydı, kullanıcı onaylı `Resume`, daemon/UI arızasında çalışan `emergency-status` / `emergency-resume`.
- **Ayrıcalık ayrımı ve yerel arayüz:** Ayrıcalıklı sistem daemon'ı + ayrıcalıksız kullanıcı oturumu ajanı (`systemd --user`), D-Bus masaüstü bildirimi, `cyrowallctl` CLI, yerel audit log.

### MVP dışında (ilk sürümde yapılmayacaklar)
- Otomatik `SIGKILL`, dosya karantinası, toplu dosya silme veya otomatik dosya geri yazımı/restore.
- Otomatik üst/kardeş süreç ağacı askıya alma (soy ağacı MVP'de yalnızca bağlamdır).
- Windows ve macOS desteği.
- Kurumsal EDR/SOC, ağ üzerinden merkezi yönetim, bulut telemetrisi veya uzak dosya içeriği analizi.
- LLM tabanlı otomatik tespit veya müdahale kararı (yerel LLM Faz 11'de varsayılan kapalı ve salt açıklayıcıdır).
- Kernel modülü yazımı veya çekirdek yaması gereksinimi.
- Snapshot'ı yedekleme olarak sunmak veya sıfır veri kaybı / tüm fidye yazılımlarını durdurma iddiası.
- Kendi kendini ağdan güncelleyen mekanizma (self-updater), gelen ağ bağlantısı dinleyen servis veya bulut/web kontrol paneli.
- Uzak/ağ dosya sistemleri (NFS/SMB), FUSE ve sandbox (Flatpak/container) için tam koruma garantisi (destek sınırları Faz 02 `docs/SUPPORT_MATRIX.md` ile belirlenir).

## 5. Çalışma modları
| Mod | Varsayılan | Dosya erişimini bekletir mi? | Süreç askıya alma | Bildirim ve kayıt | Görünür durum |
|---|---|---|---|---|---|
| `OFF` | Hayır | Hayır | Hayır | Yalnızca mod değişimi / kurtarma durumu | Kapalı |
| `OBSERVE` | Hayır | Hayır | Hayır | Yerel olay/metrik kaydı; sessiz gözlem | Gözlemde |
| `ALERT_ONLY` | **Evet** | Hayır | Hayır | Şüpheli davranışta D-Bus bildirimi + audit/incident kaydı | Uyarı (müdahale kapalı) |
| `SUSPEND` | Hayır (**açık opt-in**) | Yalnızca ADR-008/010 kapsamı onaylanırsa | Evet (yüksek güven + kimlik doğrulama + allowlist kontrolü sonrası) | D-Bus bildirimi + kalıcı incident kaydı + kurtarma rehberi | Müdahale aktif |

Kurallar:
- CyroWall hiçbir koşulda kendi modunu `SUSPEND` düzeyine yükseltmez veya izleme kapsamını genişletmez.
- `OFF` moduna geçildiğinde aktif permission-gating derhal kaldırılır; CyroWall tarafından önceden askıya alınmış süreç varsa kurtarma akışı görünür kalır.
- Aynı kullanıcı yetkisindeki bir saldırganın askıya alınmış sürece `SIGCONT` göndermesi veya kullanıcı oturumu ajanını sonlandırması olasılığına karşı koruma bileşenleri ayrıcalıklı sistem servisi olarak çalışır ve beklenmeyen devam girişimi görünür alarm üretir.

## 6. Kullanıcı kuralları, açık rıza ve KVKK/GDPR uyumu
- **Kullanıcı politikasının önceliği:** Kapsam (korunan dizinler), çalışma modu ve allowlist kullanıcının açık yapılandırmasına bağlıdır. CyroWall varsayılan allowlist (PID 1, çekirdek iş parçacıkları, CyroWall bileşenleri, kritik systemd/masaüstü süreçleri) dışında kullanıcının belirlediği istisnalara uyar.
- **Açık rıza noktaları:** Koruma klasör seçimi, `SUSPEND` modunun açılması, süreç `Resume` onayı, isteğe bağlı yerel LLM/snapshot özelliklerinin etkinleştirilmesi ve kaldırma sırasında log/veri silme işlemleri açık kullanıcı onayına bağlıdır (ayrıntılı akış: [USER_FLOWS.md](./USER_FLOWS.md), §3).
- **Çok kullanıcılı sistem kapsamı:** CyroWall yalnızca onay vermiş kullanıcının seçtiği yolları izler. Başka bir yerel kullanıcının ev dizini veya dosyaları o kullanıcının ya da sistem yöneticisinin açık rızası olmadan kapsama alınmaz.
- **KVKK ve GDPR ilkelerinin gereksinimlere etkisi:**
  - *Veri minimizasyonu:* Yalnızca olay metaverisi saklanır; dosya içeriği asla toplanmaz, okunup kaydedilmez veya dışarı aktarılmaz.
  - *Erişim ve redaksiyon sınırı:* Tam dosya yolları ve komut satırı parçaları yalnızca root erişimli incident kayıtlarında tutulur; kullanıcı bildirimi ve genel loglarda redakte edilir.
  - *Amaç sınırlaması ve sıfır gizli telemetri:* Veriler yalnızca yerel tespit, kaynak atfı ve kurtarma içindir; varsayılan ağ bağlantısı ve bulut yüklemesi yoktur.
  - *Saklama süresi ve boyut sınırı:* Tüm log ve incident depoları sabit saklama süresi, boyut tavanı ve döndürme (rotation) politikasına tabidir.
  - *Silme hakkı:* Kaldırma veya veri temizleme işleminde kayıtlar ancak kullanıcıya açıkça sorulup onay alındıktan sonra silinir.
  - *İzleme:* Ayrıntılı veri envanteri Faz 01'de, kullanıcıya dönük `PRIVACY.md` uyum belgesi Faz 14'te tamamlanır.

## 7. Proje sitesi ve dağıtım kanalı kapsamı
- **Kapsam:** Proje web sitesi yalnızca **statik tanıtım** ve **imzalı paket/checksum indirme** amaçlıdır. Kullanıcı hesabı, bulut telemetri alıcısı, uzak yönetim veya web kontrol paneli bulunmaz.
- **Dağıtım güvenliği:** Paketler yalnızca HTTPS ve imzalı depo/artifact üzerinden dağıtılır; imza doğrulama talimatı site ve `README.md` içinde yer alır. CyroWall içinde self-updater bulunmaz; güncellemeler dağıtımın paket yöneticisiyle yapılır.
- **Faz 14 güvenlik bağlantısı:** Statik site için yalnızca HTTPS (HSTS), sıkı CSP, sıfır üçüncü taraf betik/font/analitik, sıfır çerez, `X-Content-Type-Options` / `Referrer-Policy` / `Permissions-Policy` başlıkları, `security.txt`, `SECURITY.md`, barındırma/alan adı hesaplarında 2FA ve CAA/DNSSEC değerlendirmesi Faz 14 çıkış kapısına bağlanmıştır (`14-YAYIN/TODO.md`).

## 8. Açık araştırma görevleri, varsayımlar ve karar bekleyen konular

### Açık araştırma görevleri (Faz 02'ye devredildi)
1. **Sürüm hedefi ve desteklenen ilk Fedora / kernel aralığı:**
   - *Hedef:* İlk sürüm için aktif desteklenen Fedora sürümleri (ör. Fedora 41/42 ve sonrası) ile minimum çekirdek sürümünün belirlenmesi (`FAN_REPORT_PIDFD` için Linux 6.2+, modern Btrfs/cgroup v2/eBPF CO-RE için güncel Fedora çekirdeği; KDE Plasma 6 + Wayland, SELinux `enforcing`, Secure Boot/kernel lockdown açık).
   - *Çıktı:* Faz 02 `docs/SUPPORT_MATRIX.md` ve `docs/POC_RESULTS.md`.
2. **Proje lisansı ve eBPF/GPL uyumu (ADR-009):**
   - *Görev:* Kullanıcı alanı Rust bileşenleri ile opsiyonel eBPF nesneleri (Linux çekirdeğinin GPL-only eBPF helper kısıtı) için lisans uyumluluğunun değerlendirilmesi ve Faz 03 öncesinde kesinleştirilmesi.
   - *Takip:* [ADR-009](./adr/ADR-009-lisans-ve-ebpf-gpl-uyumu.md).

### Açık varsayımlar
- Kullanıcının hedef Fedora sisteminde varsayılan Btrfs dosya sistemi bulunabilir ancak ext4/XFS gibi snapshot desteklemeyen dosya sistemlerinde de temel koruma (snapshot olmadan) çalışmalıdır.
- Kullanıcı oturumu bildirimleri için D-Bus (`org.freedesktop.Notifications`) kullanılabilir kabul edilir; headless veya D-Bus'sız ortamda `cyrowallctl` ve audit log üzerinden görünürlük sürdürülür.
- Performans ve token bütçeleri Faz 00'da yalnızca hipotezdir; Faz 02 referans VM ölçümü yapılmadan kesin performans iddiası kurulmaz.

### Faz 00'da kesinleştirilmeyen teknik kararlar
Aşağıdaki mimari kararlar bilinçli olarak Faz 02 PoC ve ilgili fazlara bırakılmıştır ([DECISION_LOG.md](./DECISION_LOG.md)):
- `ADR-001` (fanotify/eBPF sınırları), `ADR-002` (libbpf CO-RE vs Aya), `ADR-003` (privileged daemon ve kullanıcı oturumu ajanı IPC/polkit modeli), `ADR-004` ve `ADR-008` (overflow / permission timeout / daemon kaybı fail-safe politikası), `ADR-009` (lisans ve eBPF/GPL uyumu), `ADR-010` (durdurma mekanizması: `SIGSTOP` / `cgroup.freeze` / `FAN_DENY`), `ADR-005` (canary), `ADR-006` (Btrfs snapshot), `ADR-007` (stop-ownership / emergency-resume), `ADR-011` (kaynak atfı kanıt modeli).

## 9. `README.md` ve `ROADMAP_MASTER.md` çelişki kontrolü
- **Sonuç:** `README.md` (§1–§9), `ROADMAP_MASTER.md` ve `00-URUN-TANIMI/TODO.md` arasında yapısal veya güvenlik değişmezi çelişkisi bulunmadı.
- **Doğrulanan uyumlar:** Varsayılan `ALERT_ONLY` modu, `SUSPEND` opt-in şartı, eBPF'nin ilk sürümde zorunlu olmaması, ayrıcalık ayrımı, yerel LLM'in karar verememesi, KVKK/GDPR veri minimizasyonu, statik proje sitesi kapsamı ve 15 fazlı yol haritası sırası birebir uyumludur.
- **Netleştirilen nokta:** `README.md` üst bilgisindeki "Fedora Workstation (ilk hedef: KDE Plasma)" ifadesi Fedora'nın güncel KDE Plasma Desktop sürüm adlandırmasıyla uyumlu biçimde §2'de not edildi; kapsam değişikliği gerektirmedi.
