# ADR-014 — İsteğe Bağlı Yerel LLM Açıklayıcı Mimarisi ve Gereklilik Değerlendirmesi

- **Durum:** Önerildi (Faz 11 uygulandı ve doğrulandı; canlı Fedora VM GGUF ağırlık ölçümü `VM-Pending`, insan kullanıcı fayda testi `UX-Pending`)
- **Tarih:** 2026-12-18
- **İlgili gereksinimler:** `README.md` §2, §4 #11–#12 · `TB5` · `T-15` · `SR-LLM-01..04` · `DH-01`, `DH-04`

## Bağlam
Faz 11, olay kanıtlarını kullanıcıya anlaşılır dille özetleyen isteğe bağlı yerel LLM açıklayıcıyı değerlendirmeyi ve uygularken güvenlik kararından, ağdan ve hassas veriden tamamen izole etmeyi gerektirir.

## Karar
1. **Deterministik şablon kalıcı varsayılan kalır:** `render_deterministic_explanation()` (`tr`/`en`) `0` token, `~50 µs` p95 gecikme ve sıfır ek RAM ile tüm temel açıklama ihtiyacını karşılar. Yerel LLM hiçbir koruma özelliğinin ön koşulu değildir ve `[optional_features] local_llm_explainer = false` varsayılanıyla kapalı gelir.
2. **Ayrıcalıksız, çevrimdışı tek-atışlık CLI alt süreç adaptörü seçildi:**
   - Önerilen runtime: yerel `llama.cpp` (`llama-cli`, `MIT`) + kullanıcı tarafından çevrimdışı sağlanan `Apache-2.0`/`MIT` `.gguf` modeli (veya `custom_local_cli`).
   - Arka planda HTTP dinleyen sunucular (`ollama` API) ve süreç içi çıkarım motorları (`candle`/`ort`) MVP dışında bırakıldı (sıfır ağ soketi, sıfır yeni Cargo bağımlılığı, `cyrowalld` içinde OOM/ayrıcalık riski yok).
   - `cyrowalld` hiçbir zaman LLM çalıştırmaz; yalnızca ayrıcalıksız `cyrowallctl incident explain --use-local-llm` yoluyla ve `euid != 0` denetimiyle çalıştırılır.
3. **Sıkı girdi/çıktı sınırları ve politika ayrımı:**
   - Yalnızca `CompressedIncidentDigest` (`RedactedIncidentView` / `RedactedIncidentDetailWire` tabanlı, `<= 6` tekilleştirilmiş kanıt, sıfır dosya içeriği/tam yol/ham `cmdline`/sır) gönderilir.
   - Sabit token tavanları: `<= 1.024` giriş / `<= 256` çıkış; `SHA-256` özet önbelleği (`<= 64` bellek içi, diske yazılmaz) ve monotonik hız sınırlayıcı (`<= 4/60s`).
   - Linux'ta varsayılan `unshare -r -n` ağ ad alanı izolasyonu + `prlimit` + `env_clear()`; desteklenmezse fail-closed deterministik fallback.
   - `policy_verified_actions` çıktısı LLM metninden yapısal olarak bağımsızdır; her hata, zaman aşımı, OOM veya prompt-injection çelişkisinde deterministik şablona düşülür.

## Sonuçlar
- **Artılar:** Sıfır yeni tedarik zinciri bağımlılığı, sıfır sıcak yol etkisi, `TB5`/`T-15` prompt injection saldırılarında deterministik koruma, LLM olmadan %100 işlevsel ürün.
- **Sınırlamalar:** Gerçek 1.5B–3B GGUF ağırlıklarıyla soğuk başlatma süresi ve kullanıcı fayda kıyaslaması tek kullanımlık Fedora Workstation VM ve Faz 12/14 UX testlerinde doğrulanacaktır.
