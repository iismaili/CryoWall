# ADR-013: İlk Sürüm (MVP) Kullanıcı Deneyimi — CLI + Freedesktop D-Bus Bildirimleri (Yerel Web Sunucusu ve GUI Paneli Yok)

- **Durum:** Önerildi (Faz 10 uygulandı; kullanıcı onayı bekliyor)
- **Tarih:** 2026-12-16
- **İlgili gereksinimler:** `README.md` §2, §4 #19 · `ADR-003` · `10-KULLANICI-DENEYIMI/TODO.md`

## Bağlam
Faz 10'da teknik olayların Fedora KDE Plasma ve GNOME masaüstü kullanıcısına anlaşılır, eyleme dönüştürülebilir ve güvenli biçimde sunulması hedeflenmektedir. Bir masaüstü kontrol paneli için üç seçenek gündeme gelmektedir: (1) yerel HTTP/web arayüzü, (2) Qt/GTK/Electron GUI uygulaması, (3) yerel CLI (`cyrowallctl`) + ayrıcalıksız `systemd --user` D-Bus bildirim ajanı (`cyrowall-agent`).

## Karar
CyroWall v1 (MVP) kullanıcı deneyimi **yalnızca yerel CLI (`cyrowallctl`) + freedesktop D-Bus masaüstü bildirimleri (`cyrowall-agent` → `org.freedesktop.Notifications`)** üzerine kurulur:
1. **Yerel web sunucusu kesinlikle açılmaz:** `cyrowalld` ve `cyrowall-agent` `PrivateNetwork=yes` altında çalışır; localhost HTTP portu, CSRF/DNS-rebinding ve tarayıcı saldırı yüzeyi oluşturulmaz (`README.md` §4 #19, `AGENTS.md`).
2. **Ayrı bir GUI çerçevesi (Qt/GTK/Electron) MVP kapsamına alınmaz:** Ek bellek (RSS bütçesi `<= 24 MiB` ajan / `<= 64 MiB` daemon), grafik bağımlılık ve tedarik zinciri bakım yükü yaratmadan KDE Plasma ve GNOME'un yerleşik bildirim merkezi (kalıcı/resident uyarılar, önem seviyeleri, aksiyon düğmeleri, ekran okuyucu erişilebilirliği) kullanılır.
3. **Eylemler güvenli CLI akışına bağlanır:** Bildirim aksiyonları hiçbir zaman doğrudan `SIGCONT` tetiklemez; kullanıcıyı doğrulama ve açık onay içeren `cyrowallctl incident show` / `cyrowallctl resume --confirm` / `cyrowallctl false-positive` akışına yönlendirir.

## Elenen Alternatifler
- **Localhost HTTP kontrol paneli (`127.0.0.1`):** Proje değişmezleri tarafından yasaklanmıştır (gelen ağ dinleyicisi yok); aynı makinedeki tarayıcı/script süreçlerinden yetkisiz tetikleme riski doğurur.
- **MVP içinde Qt6/Kirigami veya GTK4 kontrol paneli:** C++/Qt/GTK derleme zinciri, ek güvenlik yüzeyi ve bakım maliyeti getirir; çekirdek güvenlik ve paketleme (Faz 12–13) olgunlaşmadan kapsama alınması gereksizdir.

## Sonuçlar
- `cyrowall-agent` sıfır ek crate bağımlılığıyla, düşük bellek ayak iziyle çalışır ve KDE Plasma / GNOME üzerinde standart `org.freedesktop.Notifications` protokolünü kullanır.
- İleriki bir sürümde (v1 sonrası) yerel bir Qt/Kirigami sistem çekmecesi istenirse, yalnızca bu mevcut sürümlemiş Unix socket IPC v1 (`docs/IPC_PROTOCOL.md`) ve `polkit` aksiyonları üzerinden ayrıcalıksız bir istemci olarak eklenebilir; yeni ayrıcalıklı sınır gerektirmez.
