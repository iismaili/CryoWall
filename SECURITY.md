# CyroWall Güvenlik Politikası (`SECURITY.md`)

## Desteklenen Sürümler
CyroWall şu anda aktif geliştirme (`0.x`, MVP öncesi) aşamasındadır. Güvenlik düzeltmeleri yalnızca ana geliştirme dalına (`main`) ve yayımlandığında en güncel küçük sürüme (`0.y.z`) uygulanır.

## Güvenlik Açığı Bildirimi
Lütfen olası bir güvenlik açığını herkese açık GitHub Issue, Pull Request veya tartışma başlıklarında **paylaşmayın**.

- **Bildirim kanalı:** Proje deposunun özel güvenlik danışma mekanizmasını (*GitHub Private Vulnerability Reporting / Security Advisories*) kullanın; yayın aşamasında (Faz 14) imzalı PGP anahtarı ve `/.well-known/security.txt` iletişim adresi de yayımlanacaktır.
- **Yanıt hedefleri:**
  - İlk alındı onayı: en geç **3 iş günü** içinde.
  - İlk teknik değerlendirme (triyaj) ve önem derecesi: en geç **7 gün** içinde.
  - Koordineli açıklama penceresi: karmaşıklığa bağlı olarak en fazla **90 gün** (etkin istismar durumunda hızlandırılmış yama).
- **Raporda bulunması yararlı bilgiler:**
  - Etkilenen sürüm/commit, Fedora sürümü ve çekirdek sürümü (`uname -r`).
  - Yalnızca sentetik verilerle minimal yeniden üretim adımları (gerçek kötü amaçlı yazılım veya kullanıcı verisi eklemeyin).
  - Tehdit modeliyle ilişkisi (`docs/THREAT_MODEL.md`).

## Kapsam İçi ve Kapsam Dışı
- **Kapsam içi:** Ayrıcalık yükseltme (`cyrowalld`, `cyrowallctl`, `emergency-resume`, IPC), symlink/TOCTOU yoluyla kapsam dışı dosya erişimi, PID yeniden kullanımı nedeniyle yanlış sürece sinyal gönderme, incident günlüğü bütünlük atlatması, redaksiyon sızıntısı (dosya içeriği / ham `cmdline`), kuyruk/bellek DoS.
- **Kapsam dışı (`docs/THREAT_MODEL.md`):** Halihazırda root yetkisi kazanmış saldırgan, çekirdek/firmware kompromisi, fiziksel erişim veya CyroWall'un sıfır veri kaybı / tam fidye yazılımı engelleme garantisi vermemesi.

## Güvenli Test İlkesi
- Gerçek fidye yazılımı indirmeyin veya ana sisteminizde yıkıcı test yürütmeyin.
- Yalnızca tek kullanımlık VM ve açıkça belirtilmiş geçici sandbox klasörü içinde sentetik test dosyaları kullanın.
