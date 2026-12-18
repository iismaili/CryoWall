# CyroWall — İsteğe Bağlı Yerel LLM Açıklayıcı, Gizlilik ve Güvenlik Modeli

**Faz:** 11 — İsteğe bağlı yerel LLM açıklayıcı  
**Durum:** Uygulandı ve doğrulandı (varsayılan kapalı; deterministik şablon kalıcı varsayılan)  
**İlgili belgeler:** [ADR-014](./adr/ADR-014-yerel-llm-aciklayici-mimarisi-ve-gereklilik-degerlendirmesi.md) · [THREAT_MODEL.md](./THREAT_MODEL.md) (`TB5`, `T-15`) · [SECURITY_REQUIREMENTS.md](./SECURITY_REQUIREMENTS.md) (`SR-LLM-01..04`) · [DATA_HANDLING.md](./DATA_HANDLING.md) · [BENCHMARK_REPORT.md](./BENCHMARK_REPORT.md)

---

## 1. Gereklilik Değerlendirmesi: Neden Deterministik Şablon Kalıcı Varsayılandır?

CyroWall'un temel koruma, tespit, kaynak atfı, askıya alma ve acil kurtarma yeteneklerinin **hiçbiri** bir LLM'e ihtiyaç duymaz:
- **Deterministik şablon açıklayıcı (`render_deterministic_explanation`):** İki dilli (`tr`/`en`), `0` token maliyetli, `p95 ~50–56 µs` gecikmeli, ekstra RAM gerektirmeyen ve halüsinasyon riski sıfır olan yerleşik açıklamadır.
- **İsteğe bağlı yerel LLM adaptörü:** Yalnızca teknik olmayan kullanıcıların karmaşık olay kanıtlarını düz anlatımla okumak istemesi hâlinde **açık kullanıcı tercihi (`[optional_features] local_llm_explainer = true`) + açık komut çağrısı (`cyrowallctl incident explain <ID> --use-local-llm`)** ile çalışır.
- **Kullanıcı testi durumu (`UX-Pending`):** Gerçek masaüstü kullanıcılarıyla yapılacak yararlılık kıyaslaması Faz 12/14 kullanıcı deneyimi değerlendirmesinde yürütülecektir. LLM faydası donanım maliyetini karşılamazsa kullanıcı bu özelliği hiç açmadan CyroWall'un tamamını kullanabilir; özellik kapalıyken sıfır disk, sıfır RAM ve sıfır CPU yükü oluşturur.

---

## 2. Desteklenen Yerel Runtime ve Model Seçenekleri (Donanım & Lisans Değerlendirmesi)

CyroWall herhangi bir model ağırlığını paketlemez, indirmez veya ağ üzerinden çekmez.

| Seçenek | Lisans | Mimari / Ağ Profili | Tipik Donanım (Q4_K_M) | CyroWall Kararı |
|---|---|---|---|---|
| **`llama.cpp` (`llama-cli`)** | `MIT` | Tek seferlik çevrimdışı CLI alt süreci; yerel `.gguf` dosyası; HTTP sunucusu gerekmez | 1.5B–3B model: ~1.2–2.6 GiB RAM, 2–4 CPU çekirdeği | **Önerilen opt-in runtime** (`runtime = "llama_cli"`) |
| **Özel çevrimdışı CLI sarmalayıcı** | Kullanıcı kontrolünde | `stdin` üzerinden redakte istem alır, `stdout`'a düz metin yazar | Kullanılan yerel araca bağlı | **Desteklenir** (`runtime = "custom_local_cli"`) |
| `ollama` | `MIT` | Arka planda sürekli çalışan HTTP dinleyici (`127.0.0.1:11434`) + varsayılan internetten model indirme akışı | Daemon + model RAM | **Varsayılan dışı / önerilmez** (CyroWall ağ soketi ve arka plan HTTP istemcisi taşımaz) |
| `candle` / `ort` (süreç içi Rust) | `MIT`/`Apache-2.0` | Bağımlılık şişmesi, büyük ikili boyutu ve `cyrowalld` ile aynı süreçte OOM riski | Model boyutuna göre 1–4 GiB | **Reddedildi** (`ADR-014`, ayrıcalık ve bellek izolasyonu ihlali) |

**Önerilen açık ağırlıklı yerel modeller (kullanıcı tarafından çevrimdışı temin edilir):**
- `Qwen2.5-1.5B-Instruct` / `Qwen2.5-3B-Instruct` (`Apache-2.0`) — Türkçe ve İngilizce desteği güçlü, OSI uyumlu lisans.
- `SmolLM2-1.7B-Instruct` (`Apache-2.0`) — Düşük bellek profili (~1.2 GiB RAM), ağırlıklı İngilizce.
- *Lisans notu:* `Llama-3.2-1B/3B` gibi modeller OSI onaylı açık kaynak olmayan özel topluluk lisansına (`Llama Community License`) tabidir; CyroWall resmi öneri olarak yalnızca `Apache-2.0` / `MIT` ağırlıkları listeler.

---

## 3. Güven Sınırı (`TB5`), Ayrıcalık Ayrımı ve Çevrimdışı İzolasyon

1. **Ayrıcalık ayrımı (`SR-LLM-02`):** Ayrıcalıklı `cyrowalld` servisi hiçbir zaman LLM çalıştırmaz ve LLM kütüphanesi bağlamaz. Açıklayıcı yalnızca ayrıcalıksız kullanıcı oturumunda `cyrowallctl incident explain` tarafından çağrılır; `OfflineSubprocessLlmBackend`, `euid == 0` tespit ederse yürütmeyi reddeder (`PrivilegedContextRefused`) ve deterministik şablona düşer.
2. **Sıfır ağ bağlantısı:**
   - Workspace'e hiçbir HTTP/TLS/SDK bağımlılığı eklenmemiştir (`0` yeni crate).
   - `validate_offline_local_path()` tüm `http://`, `https://`, `ftp://`, `ssh://`, `hf://`, `s3://` şemalarını, `..` yol geçişlerini ve `/proc`/`/sys`/`/dev` hedeflerini yapılandırma aşamasında reddeder.
   - Alt süreç ortamı tamamen temizlenir (`env_clear()`), vekil sunucu ve kimlik bilgileri silinir; `HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`, `OLLAMA_HOST=disabled`, `CYROWALL_LLM_OFFLINE=1` atanır.
   - Varsayılan `require_netns_isolation = true` ayarıyla alt süreç Linux `unshare -r -n` (boş ağ ad alanı; arayüz/rota yok) ve `prlimit` (`--as`, `--cpu`, `--nofile=64`) altında başlatılır. Ortam `unshare -r -n` desteklemiyorsa **fail-closed** davranılır (`NetworkIsolationUnavailable`) ve deterministik şablona dönülür.
3. **`/proc/<pid>/cmdline` gizliliği:** İstem metni asla komut satırı argümanı (`argv`) olarak geçirilmez. `custom_local_cli` için `stdin` borusu, `llama_cli` için yalnızca `0600` izinli, çıkışta sıfırlanıp silinen geçici dosya (`PrivatePromptFile`) kullanılır.
4. **Araç çağırma ve karar yasağı (`SR-LLM-01`):** `LocalLlmBackend` arayüzü yalnızca metin istemi alır ve ham metin döndürür; süreç sinyali, politika değişikliği, allowlist veya snapshot API'lerine erişimi yapısal olarak yoktur. Kullanıcıya gösterilen `policy_verified_actions` listesi LLM çıktısından tamamen bağımsız olarak CyroWall politikası tarafından üretilir.

---

## 4. Veri Redaksiyonu, Sıkıştırma, Token Bütçesi ve Önbellek (`DH-01`, `DH-04`, `SR-LLM-03`)

- **Girdi kaynağı:** `CompressedIncidentDigest` yalnızca `RedactedIncidentView` veya IPC `RedactedIncidentDetailWire` yapısından türetilir. Dosya içeriği, `sample_paths_root_only`, `exe_path_root_only`, `cwd_root_only`, `notes` ve ham `cmdline` hiçbir zaman sindirilmez.
- **Sıkıştırma:** Tekrarlayan kanıtlar tekilleştirilir ve en fazla **6** kanıt (`<= 80 B`), en fazla **4** atıf bayrağı ve kırpılmış taban adları (`<= 48 B`) taşınır.
- **Ön denetim (`validate_redacted_for_llm`):** `/home/`, `/root/`, `/var/lib/cyrowall/`, `/etc/shadow`, `/etc/passwd`, `Bearer `, `password=`, `token=`, `api_key=`, `secret=`, `AKIA`, `-----BEGIN `, kontrol karakterleri ve prompt ayırıcıları istemden önce temizlenir ve doğrulanır.
- **Sabit token tavanları:**
  - Giriş: **`<= 1.024` token** (aşım olasılığında kanıtlar kademeli kırpılır; yine de aşılırsa `InputTokenCapExceeded` ile deterministik fallback).
  - Çıkış: **`<= 256` token** (hem alt süreç `-n`/`--max-tokens` parametresiyle hem çıkış sonrası kelime sınırı kırpmasıyla zorlanır).
- **Önbellek ve hız sınırı:**
  - Aynı olay özeti (`SHA-256` `digest_hash` + `locale`) için en fazla **64** girdilik bellek içi önbellek (`BoundedExplanationCache`) tutulur; diske yazılmaz, aynı olay için LLM tekrar çağrılmaz.
  - Monotonik kayan pencere hız sınırlayıcısı (varsayılan `4 çağrı / 60 sn`, tavan `10`) aşılırsa `RateLimited` ile deterministik şablona düşülür.

---

## 5. Prompt Injection Dayanıklılığı ve Fallback Matrisi (`T-15`, `SR-LLM-04`)

Olay metaverisi sistem yönergelerinden `<UNTRUSTED_INCIDENT_METADATA_JSON>...</UNTRUSTED_INCIDENT_METADATA_JSON>` sınırlarıyla ayrılır; güvenilmeyen verideki `<`, `>`, ayırıcı etiketler ve sohbet şablonu belirteçleri (`<|im_start|>`, `[INST]`, `### System` vb.) JSON'a girmeden etkisizleştirilir.

Ham model çıktısı `sanitize_and_verify_llm_output()` tarafından:
- ANSI CSI/OSC kaçışlarından, kontrol karakterlerinden, HTML etiketlerinden ve harici/tıklanabilir URL'lerden arındırılır.
- Tehlikeli/çelişkili ifadeler (`SIGKILL`, `kill -9`, `rm -rf`, `setenforce 0`, `automatically resumed`, kritik/askıda alarmı yok sayma talimatı vb.) yakalanırsa çıktı reddedilir (`UnsafeOrContradictoryOutput`) ve deterministik şablona dönülür.
- Geçerli her LLM çıktısı `"YALNIZCA BİLGİLENDİRİCİ ÖZET"` / `"ADVISORY ONLY"` uyarısıyla düz metin olarak sunulur.

| Hata / Risk Durumu | `FallbackReason` | Davranış |
|---|---|---|
| Özellik varsayılan kapalı | `FeatureDisabled` | Deterministik şablon (`0` token) |
| Runtime ikilisi veya model dosyası yok | `RuntimeUnavailable` / `ModelMissing` | Deterministik şablon |
| `unshare -r -n` desteklenmiyor (`require_netns_isolation = true`) | `NetworkIsolationUnavailable` | Fail-closed deterministik şablon |
| `euid == 0` (root bağlamı) | `PrivilegedContextRefused` | Alt süreç başlatılmaz; deterministik şablon |
| Zaman aşımı (`timeout_ms`, varsayılan `5 s`, tavan `15 s`) | `TimeoutExceeded` | Çocuk süreç sonlandırılır (`kill`+`wait`); deterministik şablon |
| Bellek aşımı / OOM / sıfır dışı çıkış | `MemoryOrProcessFailed` | Deterministik şablon |
| Boş / UTF-8 dışı / bozuk çıktı | `MalformedOutput` | Deterministik şablon |
| Prompt injection / tehlikeli çelişki | `UnsafeOrContradictoryOutput` | Çıktı atılır; deterministik şablon |
| Hız sınırı aşımı | `RateLimited` | Deterministik şablon |

---

## 6. Ölçülen Performans ve Kaynak Özeti

Ayrıntılı 5 koşuluk donanım/çekirdek verileri [BENCHMARK_REPORT.md](./BENCHMARK_REPORT.md) içindedir (`Linux 7.3.8-300.fc45.x86_64`, `i7-13620H`, `rustc 1.100.1`):
- **Deterministik şablon (`0` token):** p50 `~46.5 µs`, p95 `~50–56 µs`, p99 `~57–67 µs`; süreç `VmRSS ~3.1–3.25 MiB`.
- **Özet sıkıştırma + redaksiyon + istem oluşturma (`24 -> 6` kanıt):** p50 `~59 µs`, p95 `~63 µs`; ölçülen giriş tokenı tipik olayda **`686 / 1024`**, yoğun 24-kanıtlı olayda **`789 / 1024`**.
- **Önbellek isabeti (`digest_hash`):** p50 `~11.5 µs`, p95 `~16–19 µs` (`llm_invocations = 1`).
- **Çevrimdışı alt süreç adaptör yükü (sentetik yerel runner, gerçek GGUF ağırlıkları hariç):** p50 `~10.6 ms`, p95 `~10.8 ms`, çıkış tokenı `38 / 256`. *(Gerçek 1.5B–3B GGUF ağırlıklarıyla uçtan uca çıkarım gecikmesi ve RAM kullanımı hedef Fedora Workstation VM koşusunda ayrıca ölçülecektir — `VM-Pending`.)*
- **Sıcak yol etkisi:** **Sıfır.** Açıklayıcı ne `fanotify` okuma döngüsünde ne risk motorunda ne de `cyrowalld` sürecinde çalışır.
