# ADR-008: `fanotify` Permission Timeout ve Daemon Kaybı Fail-Safe Politikası

- **Durum:** Önerildi — `OBSERVE`/`ALERT_ONLY` salt-notify kuralı sabitlendi; `FAN_OPEN_PERM` VM ölçümü `VM-Pending`; kullanıcı onayı bekliyor
- **Tarih:** 2026-12-09
- **İlgili gereksinimler:** `SR-FAIL-01`, `SR-FAIL-03`, `T-04`, `README.md` §2

## Bağlam
Linux `fanotify` iki kökten farklı olay sınıfı sunar:
- **Asenkron gözlem (`FAN_CLASS_NOTIF` — ör. `FAN_CLOSE_WRITE`, `FAN_CREATE`, `FAN_MOVED_TO`):** Dosya G/Ç çağrısını hiçbir durumda bekletmez.
- **Senkron izin denetimi (`FAN_CLASS_CONTENT` — ör. `FAN_OPEN_PERM`):** Çekirdek, dosya `open()` çağrısını `cyrowalld` `FAN_ALLOW` veya `FAN_DENY` yanıtı dönene kadar askıya alır.

Daemon yavaşladığında (ör. ağır CPU/disk yükü veya kilitlenme) senkron `FAN_OPEN_PERM` tüm masaüstü dosya erişimlerini doğrudan geciktirir veya dondurur (`T-04`).

## Karar
1. **Varsayılan ve MVP politikası = Yalnızca asenkron gözlem (`FAN_CLASS_NOTIF`, SIFIR `FAN_*_PERM` işareti):**
   - `OFF`, `OBSERVE`, `ALERT_ONLY` (varsayılan) **ve MVP opt-in `SUSPEND`** modlarında `FAN_OPEN_PERM` / `FAN_ACCESS_PERM` **kullanılmaz**.
   - Bu sayede `OBSERVE` ve `ALERT_ONLY` modlarında dosya G/Ç'si matematiksel olarak hiçbir koşulda bekletilmez (`SR-FAIL-01`).
   - Hızlı müdahale opt-in `SUSPEND` modunda asenkron tespit + `pidfd` tabanlı durdurma (ADR-010) ile sağlanır.
2. **İleri aşama / deneysel opt-in `FAN_OPEN_PERM` güvenlik sözleşmesi (etkinleştirilirse zorunlu):**
   - İleride yalnızca belirli yüksek riskli kanarya/hedef kapsamlarda açık opt-in permission-gating eklenirse aşağıdaki üç fail-safe koşulu zorunludur:
     - **Sıkı yanıt deadline'ı (ör. ≤ 50 ms):** Süre aşımında veya iç kuyruk doluluğunda derhal **fail-open (`FAN_ALLOW`)** yanıtı yazılır, timeout sayacı artırılır ve `degraded` uyarısı üretilir (`SR-FAIL-03`).
     - **Devre kesici (circuit breaker):** Kısa pencerede ardışık timeout (ör. 5 saniyede ≥ 3 timeout) gerçekleşirse permission mark otomatik kaldırılır ve daemon salt-notify (`FAN_CLASS_NOTIF`) yoluna düşer.
     - **Daemon çökmesi / fd kapanışı:** Daemon aniden kapandığında çekirdeğin `fanotify` fd'sini kapatarak bekleyen tüm `open()` çağrılarını **fail-open** serbest bıraktığı VM PoC'siyle (`poc_fanotify_priv.c`) doğrulanır.

## Elenen Alternatifler
- **Varsayılan olarak tüm korunan dizinlerde `FAN_OPEN_PERM`:** Masaüstü uygulamalarını (tarayıcı, IDE, KDE servisleri) daemon gecikmesine doğrudan bağlayarak sistem kilitlenmesi riski (`T-04`) doğurur; elendi.
- **Timeout anında `FAN_DENY` (fail-closed):** Yanlış bir daemon yavaşlamasında kullanıcının kendi dosyalarına erişimini keser (`A1` erişilebilirlik ihlali); elendi.

## Sonuçlar
- Kullanıcı dosya erişilebilirliği (`A1`) en yüksek öncelikle korunur; daemon yavaşlaması veya çökmesi masaüstünü kilitlemez.
- Koruma etkisi bedeli: Asenkron notify modunda şüpheli süreç durdurulmadan önce ilk birkaç dosya değişebilir (`files-lost-before-stop` hipotezi `docs/SUCCESS_METRICS.md` içinde açıkça izlenir; "sıfır veri kaybı" iddia edilmez).
- `poc_fanotify_priv.c` ile VM üzerinde `FAN_OPEN_PERM` gecikmesi, 20 ms stall etkisi ve fd-kapanış fail-open davranışı referans veri olarak ölçülecektir.
