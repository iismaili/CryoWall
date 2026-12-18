# CyroWall Statik Proje Sitesi — Dağıtım, Barındırma ve DNS Güvenliği

**Kapsam:** `site/` statik proje tanıtım ve imzalı indirme rehberi sitesi (`SR-SC-04`, `.agents/rules/privacy-supply-chain.md`).  
**Sınır:** Bu site hiçbir kullanıcı verisi işlemez, oturum açma/panel/API barındırmaz, çerez oluşturmaz ve üçüncü taraf betik/yazı tipi/analitik içermez.

---

## 1. Zorunlu HTTP Güvenlik Başlıkları (`site/_headers` & `site/nginx-security-headers.conf`)

- **Yalnızca HTTPS + HSTS:** Port 80 istekleri kalıcı `301` ile HTTPS'ye yönlendirilir; `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` gönderilir.
- **Sıkı CSP:** `default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; upgrade-insecure-requests`. `unsafe-inline`, `unsafe-eval` ve dış origin yasaktır.
- **Ek başlıklar:** `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()`.
- **Çerez yasağı:** Hiçbir yanıtta `Set-Cookie` başlığı bulunmaz.
- **`security.txt`:** `/.well-known/security.txt` (RFC 9116) yayımlanır; canlı alan adı kesinleştiğinde `Canonical:` satırı ve gerekirse `Encryption:` (yayımlanan OpenPGP genel anahtarı HTTPS URL'si) güncellenir.

---

## 2. Alan Adı, Barındırma ve Hesap Güvenliği

1. **Zorunlu 2FA (Donanım Anahtarı Tercihli):** Alan adı kayıt kuruluşu (registrar), DNS sağlayıcısı, statik barındırma hesabı ve git deposu bakıcı hesaplarının tamamında FIDO2/WebAuthn donanım anahtarı (veya en azından TOTP 2FA) zorunludur; SMS tabanlı 2FA kapatılır.
2. **Alan adı kilidi:** Registrar düzeyinde transfer kilidi (`clientTransferProhibited`) etkinleştirilir.
3. **Sürüm paketleri:** İndirme bağlantıları yalnızca HTTPS ve imzalı depo/release uçlarına yönlendirilir; sürüm OpenPGP genel anahtarı parmak izi site, `README.md` ve `docs/INSTALL_FEDORA.md` içinde tutarlı yayımlanır.

---

## 3. CAA ve DNSSEC Değerlendirmesi

| Kontrol | Karar ve Uygulama | Doğrulama Komutu |
|---|---|---|
| **CAA (Certification Authority Authorization)** | **Zorunlu.** Yalnızca seçilen TLS sertifika otoritesine izin verilir, wildcard sertifika engellenir ve ihlal bildirimi tanımlanır:<br>`@ IN CAA 0 issue "letsencrypt.org"` *(veya seçilen barındırma CA'sı)*<br>`@ IN CAA 0 issuewild ";"`<br>`@ IN CAA 0 iodef "mailto:security@<alan-adi>"` | `dig +short CAA <alan-adi>` |
| **DNSSEC** | **Önerilen ve değerlendirilen.** Barındırma/DNS sağlayıcısı ve TLD destekliyorsa DNSSEC etkinleştirilir; DS kaydı registrar'a girilir ve zincir doğrulanır. Desteklemeyen sağlayıcı seçilmez. | `dig +dnssec +short DS <alan-adi>` ve `delv <alan-adi>` |

---

## 4. Dağıtım Öncesi ve Sonrası Doğrulama

```bash
# Dağıtım öncesi kaynak ve _headers politikası denetimi (çevrimdışı)
python3 scripts/verify_release_and_site.py --site-dir site --headers-file site/_headers --check-docs

# Canlı dağıtım sonrası HTTP başlık ve çerez denetimi (yayın anında)
curl -sI https://<alan-adi>/ | grep -iE 'strict-transport-security|content-security-policy|x-content-type-options|referrer-policy|permissions-policy|set-cookie'
curl -sSf https://<alan-adi>/.well-known/security.txt
```
