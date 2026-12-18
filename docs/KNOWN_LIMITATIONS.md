# CyroWall — Bilinen Sınırlamalar, Uyumsuzluklar ve Doğrulama Sınırları (`docs/KNOWN_LIMITATIONS.md`)

**Sürüm:** `0.1.0` · **Son güncelleme:** 2026-12-18  
**İlgili belgeler:** [SUPPORT_MATRIX.md](./SUPPORT_MATRIX.md) · [TEST_MATRIX.md](./TEST_MATRIX.md) · [THREAT_MODEL.md](./THREAT_MODEL.md) · [SECURITY_REVIEW.md](./SECURITY_REVIEW.md) · [CLAIMS_LEDGER.md](./CLAIMS_LEDGER.md)

> [!IMPORTANT]
> CyroWall bir antivirüs, çevrimdışı yedekleme çözümü veya kurumsal EDR yerine geçmez. Aşağıdaki sınırlamalar ilk sürüm (`v0.1.0`) için açıkça kabul edilen teknik ve mimari sınırlardır.

---

## 1. Güvenlik ve Tespit Sınırları

1. **Sıfır veri kaybı garantisi yoktur:** Davranış tabanlı tespit, şüpheli süreç ilk birkaç dosyayı değiştirdikten sonra tetiklenir (`phase12_hardening_bench` sentetik ölçümlerinde canary tetiklemeli saldırıda `3` dosya, canary'den kaçınan hızlı patlamada `14–20` dosya). **Btrfs snapshot'ları yedekleme değildir**; düzenli çevrimdışı/harici yedekleme zorunludur.
2. **Çok yavaş (trickle) ve canary'den kaçınan saldırılar:** Varsayılan `30 s` kayan pencere hız eşiğinin altında kalan (ör. dakikada birkaç dosya) ve canary dosyalarına dokunmayan değişiklikler tespit edilemeyebilir.
3. **Aynı-UID `SIGCONT` kaçış yarış penceresi (`ADR-010`, `T-07`):** Aynı yerel kullanıcı yetkisindeki bir saldırgan CyroWall'un `SIGSTOP` ile durdurduğu sürece `SIGCONT` gönderebilir. Ayrıcalıklı `cyrowalld` bu kaçışı yoklama döngüsünde (varsayılan `250 ms`) yakalar, bastırılamaz alarm üretir ve süreci yeniden durdurur; ancak iki yoklama arasında kısa bir yarış penceresi kalır.
4. **Root, çekirdek ve donanım yazılımı kompromisi kapsam dışıdır (`README.md` §4 #14):** Halihazırda `root` yetkisi elde etmiş veya çekirdeği/firmware'i ele geçirmiş saldırgana karşı mutlak koruma iddia edilmez.
5. **Üst ve kardeş süreç ağaçları otomatik durdurulmaz (`SR-RESP-05`):** MVP'de üst süreç zinciri yalnızca kaynak atfı bağlamıdır; paralel çalışan kardeş süreçler tespit edildiğinde uyarı üretilir ancak tüm süreç ağacı otomatik askıya alınmaz.
6. **`SIGKILL`, otomatik dosya silme, otomatik karantina ve otomatik dosya geri yazımı yoktur:** `SUSPEND` modu yalnızca geri alınabilir `SIGSTOP` kullanır; Btrfs geri yükleme iki aşamalı açık kullanıcı onaylı kılavuzlu akışla yürütülür.

---

## 2. Çekirdek, Dosya Sistemi ve Platform Uyumsuzlukları

Tam tablo için [docs/SUPPORT_MATRIX.md](./SUPPORT_MATRIX.md) belgesine bakın.

| Alan | Durum (`v0.1.0`) | Teknik Neden ve Kullanıcı Etkisi |
|---|---|---|
| **Windows / macOS** | Desteklenmez | Linux `fanotify`, `pidfd`, `systemd`, `polkit` ve opsiyonel `libbpf`/`Btrfs` üzerine kuruludur |
| **Ağ dosya sistemleri (NFS / SMB / CIFS)** | Desteklenmez | Uzak sunucu veya diğer istemci değişiklikleri yerel çekirdek `fanotify` olaylarına yansımaz |
| **FUSE (`sshfs`, `gvfs`, `rclone`, `encfs`)** | Desteklenmez / Kısmi | Kullanıcı alanı VFS sınırları nedeniyle güvenilir koruma vaat edilmez |
| **OverlayFS / Flatpak / Container içi işlemler** | Kısmi (kısıtlı atıf) | Ayrı PID/mount ad alanları nedeniyle atıf `Flatpak`/`Container` olarak işaretlenir; kanıt yetersizse `unknown` döner ve otomatik müdahale yapılmaz |
| **Btrfs iç içe (nested) subvolume'lar** | Snapshot'a dahil değil | Btrfs üst subvolume snapshot'ı iç içe subvolume'u boş dizin (stub) olarak bırakır; CyroWall tarayıp uyarı verir |
| **ext4 / XFS** | Dosya koruması tam; snapshot yok | `fanotify` gözlem ve `ALERT_ONLY`/`SUSPEND` tam çalışır; Btrfs snapshot katmanı devre dışıdır |
| **Linux `< 6.2` (`FAN_REPORT_PIDFD` yok)** | Kısmi (güvenli düşüş) | `/proc/<pid>/stat` (`starttime`) + `exe` fallback'i kullanılır; belirsizlikte otomatik `SUSPEND` yasaktır |
| **Linux `< 5.8`, BTF yok veya `lockdown=confidentiality`** | `fanotify`-only düşüş | Opsiyonel eBPF telemetrisi görünür kodla (`CYROWALL-E3002`) kapanır; dosya koruması `fanotify` ile sürer |
| **`mmap(MAP_SHARED)` uzun ömürlü yazmalar** | `fanotify` kör noktası | `mmap`/`msync` yazmaları `FAN_MODIFY` üretmez; olay yalnızca dosya tanımlayıcısı kapandığında (`FAN_CLOSE_WRITE`) görünür |
| **Kapsam dışı hardlink yazmaları** | Kısmi sınır | Dizin-içi inode izlemesi dış hardlink'i kaçırabilir; ayrıcalıklı daemon `FAN_MARK_FILESYSTEM` ile azaltır ancak tam garanti vermez |
| **Opsiyonel masaüstü GUI (`cyrowall-ui`) kapsamı** | İnce IPC v1 istemcisi | Daemon kapalıyken acil kurtarma (`emergency-*`), tam dosya yolu (`--sensitive`), Btrfs restore planı ve allowlist/canary dosya yönetimi root/CLI (`cyrowallctl`) üzerinde kalır; GUI bunları shell ile çalıştırmaz, kopyalanabilir komut rehberi sunar |
| **IPC v1 olay liste penceresi (`list_redacted_incidents`)** | Yanıt başına `<= 16` özet | Mevcut IPC v1 tek çerçeve (`4096 B`) sınırı gereği daemon yanıtı en fazla `16` redakte özet döndürür; GUI tarafında sanallaştırma + sayfalama (`2.000` sentetik kayda kadar) hazırdır, geçmiş arşiv sorguları için `cyrowallctl events` kullanılır |

---

## 3. Henüz Yürütülmemiş Doğrulamalar (`VM-Pending` & `UX-Pending`)

CyroWall `v0.1.0` şu ana kadar Fedora 45 KDE Plasma ayrıcalıksız sandbox ortamında (`7.3.8-300.fc45.x86_64`) derlenmiş, test edilmiş ve ölçülmüştür. Aşağıdaki doğrulamalar **tamamlanmış gibi raporlanmaz** ve yayın öncesi/sonrası tek kullanımlık ayrıcalıklı VM ile insan değerlendirmesi gerektirir:

| Kalem | Etiket | Hazır Doğrulama Betiği / Yolu |
|---|---|---|
| Temiz Fedora VM'de `dnf install` / `upgrade` / `downgrade` / `remove` (`cyrowall` + opsiyonel `cyrowall-ui`), `rpmlint` ve canlı SELinux `Enforcing` AVC denetimi | **`VM-Pending`** | `scripts/run_vm_packaging_tests.sh` |
| 24 saat kesintisiz daemon + ajan soak testi, boşta `< %0,5` CPU ve `systemd-run` cgroup v2 `CPUQuota=25%` / `IOWeight=50` doğrulaması | **`VM-Pending`** | `scripts/run_vm_soak_24h.sh` |
| Ayrıcalıklı `CAP_SYS_ADMIN` `FAN_REPORT_PIDFD` / `FAN_OPEN_PERM` / `O_DIRECT` / `io_uring` ve `name_to_handle_at(2)` VM testleri | **`VM-Pending`** | `02-TEKNIK-FIZIBILITE/poc/vm/run_vm_pocs.sh` |
| Canlı `CAP_BPF` + `bpftool`/verifier + çekirdek matrisi (Linux 6.x, `lockdown=integrity/confidentiality`) | **`VM-Pending`** | `scripts/run_vm_ebpf_matrix.sh` |
| Canlı loopback Btrfs RO snapshot + nested subvolume + fiziksel/loopback NVMe `ionice` G/Ç testi | **`VM-Pending`** | `scripts/run_vm_btrfs_tests.sh` |
| Canlı KDE Plasma / GNOME Wayland oturumunda `cyrowall-ui` pencere/HiDPI + D-Bus bildirimi + etkileşimli `polkit` (`pkcheck`) testi | **`VM-Pending`** | Faz 10 / 13 & UI Faz 07 VM oturumu |
| Gerçek GGUF ağırlıklarıyla yerel LLM çıkarım gecikme/bellek ölçümü | **`VM-Pending`** | `docs/LOCAL_LLM_PRIVACY.md` |
| Nightly `cargo-fuzz` uzun süreli libFuzzer koşusu (10 hedef) | **`VM-Pending`** | `fuzz/fuzz_targets/*.rs` |
| Bildirim anlaşılırlığı, `Resume`/FP akışı ve yerel LLM fayda insan değerlendirmesi | **`UX-Pending`** | `docs/USER_GUIDE.md` & `docs/LOCAL_LLM_PRIVACY.md` |
| Canlı proje web sitesi barındırma sonrası dış TLS/HSTS/CSP/CAA/DNSSEC taraması | **`Deploy-Pending`** | `site/DEPLOYMENT_SECURITY.md` & `scripts/verify_release_and_site.py` |
