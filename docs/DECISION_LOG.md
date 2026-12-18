# Mimari karar kayıtları indeksi

Önemli kararları `docs/adr/ADR-NNN-baslik.md` dosyalarında tut.

| ADR | Konu | Durum |
|---|---|---|
| [ADR-001](./adr/ADR-001-fanotify-ve-ebpf-sorumluluk-sinirlari.md) | fanotify ve eBPF sorumluluk sınırları | Önerildi (Faz 02; VM doğrulaması + kullanıcı onayı bekliyor) |
| [ADR-002](./adr/ADR-002-libbpf-core-ve-aya-secimi.md) | libbpf CO-RE ve Aya seçimi | Önerildi — ön tercih `libbpf CO-RE` (VM doğrulaması + kullanıcı onayı bekliyor) |
| [ADR-003](./adr/ADR-003-privileged-daemon-ve-kullanici-oturumu-arayuzu.md) | privileged daemon ve kullanıcı oturumu arayüzü | Önerildi (Faz 10 uygulandı: Unix socket IPC v1, `SO_PEERCRED`, `polkit` policy XML + `systemd --user` `1.0 OK :-)` doğrulandı; canlı KDE/GNOME + `polkit` VM koşusu `VM-Pending`) |
| [ADR-004](./adr/ADR-004-olay-tasmasi-ve-kuyruk-failsafe-politikasi.md) | event overflow / kuyruk fail-safe politikası | Önerildi (Sandbox `FAN_Q_OVERFLOW` doğrulandı; kullanıcı onayı bekliyor) |
| [ADR-005](./adr/ADR-005-canary-yerlesimi-ve-izin-modeli.md) | canary yerleşimi ve izin modeli | Önerildi (Faz 05 uygulandı ve sandbox + canlı Linux `fanotify` testleriyle doğrulandı; kullanıcı onayı bekliyor) |
| [ADR-006](./adr/ADR-006-btrfs-snapshot-kapsami-ve-restore-ux.md) | Btrfs snapshot kapsamı, izolasyon, zaman çizelgesi korelasyonu ve restore UX | Önerildi (Faz 09 uygulandı ve sandbox testleri/benchmark'larıyla doğrulandı; VM loopback koşusu + kullanıcı onayı bekliyor) |
| [ADR-007](./adr/ADR-007-askiya-alinan-surec-sahipligi-ve-emergency-resume.md) | Askıya alınan süreç sahipliği ve emergency-resume | Önerildi (Sandbox PoC doğrulandı; canlı watchdog/polkit VM + onay bekliyor) |
| [ADR-008](./adr/ADR-008-fanotify-permission-timeout-ve-daemon-kaybi-failsafe.md) | fanotify permission timeout ve daemon kaybı fail-safe politikası | Önerildi (Varsayılan salt-notify; `FAN_OPEN_PERM` VM ölçümü + onay bekliyor) |
| [ADR-009](./adr/ADR-009-lisans-ve-ebpf-gpl-uyumu.md) | Proje lisansı ve eBPF/GPL uyumu | **Kabul edildi** (Kullanıcı onaylı: `MIT OR Apache-2.0` + eBPF `Dual MIT/GPL`) |
| [ADR-010](./adr/ADR-010-durdurma-mekanizmasi-sigstop-cgroup-freezer-fandeny.md) | Durdurma mekanizması: SIGSTOP / cgroup freezer / FAN_DENY | Önerildi (`pidfd` `SIGSTOP` + self-`SIGCONT` alarmı; `cgroup.freeze` VM + onay bekliyor) |
| [ADR-011](./adr/ADR-011-kaynak-atfi-kanit-modeli-ve-guven-duzeyleri.md) | Kaynak atfı kanıt modeli ve güven düzeyleri | Önerildi (Faz 06 doğrulandı) |
| [ADR-012](./adr/ADR-012-ebpf-telemetri-kapsami-hacim-filtreleri-ve-ek-baglam.md) | eBPF telemetri kapsamı, hacim filtreleri ve ek bağlam | Önerildi (Faz 08 doğrulandı; VM verifier koşusu bekliyor) |
| [ADR-013](./adr/ADR-013-cli-ve-dbus-bildirim-ux-paneli-karari.md) | MVP kullanıcı deneyimi: CLI + freedesktop D-Bus bildirimleri (GUI/web paneli yok) | Önerildi (Faz 10 uygulandı; kullanıcı onayı bekliyor) |
| [ADR-014](./adr/ADR-014-yerel-llm-aciklayici-mimarisi-ve-gereklilik-degerlendirmesi.md) | İsteğe bağlı yerel LLM açıklayıcı mimarisi ve gereklilik değerlendirmesi | Önerildi (Faz 11 uygulandı; deterministik şablon varsayılan, VM GGUF & kullanıcı testi `VM-Pending`/`UX-Pending`) |
| [ADR-015](./adr/ADR-015-fedora-rpm-paketleme-imzalama-ve-selinux-stratejisi.md) | Fedora RPM paketleme, GPG imzalama, SELinux modülü, SBOM ve veri koruyan kaldırma stratejisi | Önerildi (Faz 13 uygulandı; çevrimdışı RPM, `.pp`, CycloneDX SBOM ve doğrulayıcı geçti; temiz VM `dnf`/`Enforcing`/`rpmlint` `VM-Pending`) |
