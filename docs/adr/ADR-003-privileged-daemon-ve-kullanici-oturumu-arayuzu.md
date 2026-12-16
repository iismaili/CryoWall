# ADR-003: Ayrıcalıklı Daemon ve Kullanıcı Oturumu Arayüzü (Yetki Ayrımı & IPC)

- **Durum:** Önerildi — Sandbox IPC + `systemd-analyze` doğrulandı; canlı `polkit` + `systemd --user` VM testi `VM-Pending`
- **Tarih:** 2026-12-09
- **İlgili gereksinimler:** `SR-AUTH-01`, `SR-AUTH-02`, `SR-MULTI-01..02`, `DH-04`, `T-07`, `T-17`

## Bağlam
Aynı-UID saldırgan (`P5`) kullanıcının masaüstü oturumundaki yardımcıları öldürebilir veya kullanıcı yazabilir config dosyalarını değiştirebilir (`T-07`). Öte yandan ayrıcalıklı daemon'ın doğrudan kullanıcının D-Bus oturumuna bağlanması yetki sınırını ihlal eder (`architecture.md`).

## Karar
CyroWall üç ayrı yetki sınırına bölünür:
1. **`cyrowalld` (Ayrıcalıklı sistem servisi, `systemd`):**
   - `PrivateNetwork=yes`, `ProtectSystem=strict`, `NoNewPrivileges=yes`, dar `CapabilityBoundingSet` (`CAP_SYS_ADMIN CAP_KILL CAP_DAC_READ_SEARCH`, opsiyonel `CAP_BPF CAP_PERFMON`), `MemoryHigh=40M`, `MemoryMax=64M`, `CPUQuota=25%`, `WatchdogSec=30s`, `Restart=on-failure`.
   - Faz 02 sandbox doğrulaması: `systemd-analyze security --offline=yes` → **`2.1 OK :-)`**.
   - Politika (`/etc/cyrowall`), canary metadata ve incident günlüğü (`/var/lib/cyrowall`) `root:root` `0700`/`0600` izinli tutulur.
2. **`cyrowall-agent` (Ayrıcalıksız kullanıcı oturumu ajanı, `systemd --user`):**
   - Kullanıcının KDE Plasma / GNOME oturumunda çalışır, `cyrowalld` ile yalnızca `/run/cyrowall/cyrowalld.sock` Unix domain socket üzerinden haberleşir.
   - `cyrowalld` yalnızca redakte edilmiş bildirim özetlerini gönderir (tam dosya yolları ve ham `cmdline` yok — `DH-04`).
   - `cyrowall-agent` beklenmedik şekilde öldürülürse (`P5`), `systemd --user` `Restart=always` ile yeniden başlatır ve `cyrowalld` kopuşu audit/alarm kaydına işler (`SR-RESP-04`).
3. **IPC Güvenliği ve `polkit` Yetkilendirmesi:**
   - Versiyonlu, sabit maksimum boyutlu (`≤ 4096 B`) çerçeveli protokol; bağlantı ve UID başına hız sınırlaması (sandbox `poc_emergency_and_ipc.py` ile doğrulandı).
   - Her bağlantıda `SO_PEERCRED` (`pid`, `uid`, `gid`) + `pidfd` doğrulanır; her kullanıcı yalnızca kendi UID kapsamındaki redakte özetleri görür (`SR-MULTI-02`).
   - Salt-okunur durum sorguları (`status`, kendi redakte `incident list`) eşleşen UID için ek parola istemez.
   - **Durum değiştiren ayrıcalıklı işlemler** (`mode -> SUSPEND`, `mode -> OFF`, `Resume`, global allowlist/politika değişikliği) **`polkit` (`org.cyrowall.policy`)** üzerinden `auth_admin_keep` / aktif oturum kullanıcı yetkilendirmesi gerektirir; böylece arka planda çalışan sessiz bir aynı-UID saldırgan süreci `cyrowalld` soketine bağlanıp korumayı kapatamaz veya kendini `Resume` edemez.

## Elenen Alternatifler
- **`cyrowalld`'un doğrudan kullanıcı D-Bus oturumuna (`DBUS_SESSION_BUS_ADDRESS`) bağlanması:** Ayrıcalıklı servisin güvenilmeyen kullanıcı ortamına ve D-Bus uygulamalarına doğrudan temas etmesi yetki yükseltme/DoS yüzeyi açar; elendi.
- **Yalnızca Unix socket dosya grubu (`cyrowall` grubu) ile yetkilendirme:** Aynı-UID saldırgan da aynı kullanıcı grubunda olacağından `SUSPEND -> OFF` veya `Resume` çağrısını sessizce yapabilir; polkit etkileşimli yetkilendirmesi zorunludur.
- **TCP/localhost HTTP API:** Gelen ağ dinleyicisi yasaktır (`README.md` §4 #19, `PrivateNetwork=yes`).

## Sonuçlar
- `cyrowall-agent` öldürülse dahi koruma ve incident günlüğü `cyrowalld` tarafında kesintisiz devam eder; kullanıcı `cyrowallctl` veya `emergency-status` ile tam kontrolü korur.
- Canlı Fedora VM'de `polkit` aksiyon XML'i ve `systemd --user` bildirim akışı Faz 10 / VM doğrulamasıyla test edilecektir.
