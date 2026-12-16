# CyroWall — Opsiyonel eBPF Telemetri Desteği ve İşletim Kılavuzu

**Faz:** 08 — eBPF telemetri katmanı  
**Son güncelleme:** 2026-12-16  
**İlgili ADR'ler:** [ADR-001](./adr/ADR-001-fanotify-ve-ebpf-sorumluluk-sinirlari.md) · [ADR-002](./adr/ADR-002-libbpf-core-ve-aya-secimi.md) · [ADR-009](./adr/ADR-009-lisans-ve-ebpf-gpl-uyumu.md) · [ADR-012](./adr/ADR-012-ebpf-telemetri-kapsami-hacim-filtreleri-ve-ek-baglam.md)

> [!IMPORTANT]
> eBPF CyroWall için **opsiyonel ve salt-telemetri** bir katmandır. eBPF kapalıyken, çekirdek/BTF uyumsuzken veya `lockdown=confidentiality` altındayken CyroWall temel dosya korumasını `fanotify`-only modunda kesintisiz sürdürür. CyroWall hiçbir koşulda SELinux, Secure Boot veya kernel lockdown'ı devre dışı bırakmaz.

---

## 1. Mimari ve Güvenlik Sınırları

| Katman | Bileşen | Sorumluluk ve Sınır |
|---|---|---|
| **Çekirdek (`Dual MIT/GPL`)** | `bpf/cyrowall_telemetry.bpf.c`, `bpf/cyrowall_abi.h` | Sabit **96 bayt** sürümlü (`v1`) tracepoint metaverisini `BPF_MAP_TYPE_RINGBUF`'a yazar; hacim filtreleri (`filter_cfg`), `drop_count` ve `filtered_count` per-CPU sayaçları. **Asla `bpf_send_signal`, dosya içeriği okuma, ham `argv` veya risk kararı içermez.** |
| **Çekirdek Domain (`cyrowall-core`)** | `crates/cyrowall-core/src/ebpf/{abi,config,pipeline}.rs` | `#![forbid(unsafe_code)]` 96-bayt ABI ayrıştırıcı, `[ebpf]` yapılandırma doğrulaması, monotonik `fanotify`+`eBPF` çift-olay tekilleştirici (`EventDeduplicator`), sınırlı kısa ömürlü süreç bağlam önbelleği (`BoundedLruTable`, `<= 2.048`) ve görünür düşüş/backpressure durumu. |
| **Platform Adaptörü (`cyrowall-platform`)** | `crates/cyrowall-platform/src/ebpf/{compat,elf_verify,libbpf_loader,mod}.rs` | Salt-okunur çalışma zamanı uyumluluk denetimi (`probe_ebpf_runtime`), ön-yükleme saf-Rust ELF64 `Dual MIT/GPL` lisans ve bölüm doğrulaması, `--features ebpf` altında dinamik `libbpf.so.1` yükleyici + deterministik RAII `Drop`/`unload()` temizliği. |
| **Daemon & CLI** | `cyrowalld`, `cyrowallctl` | Hata/uyumsuzlukta görünür `CYROWALL-E3001`/`CYROWALL-E3002` teşhisiyle `fanotify`-only fallback; `IpcResponse::Status` içinde `ebpf_active`, `ebpf_dropped_total` ve `degraded_reasons`. |

---

## 2. Hook Seçimi ve Çekirdek Kararlılığı

Yalnızca çekirdek sürümleri arasında kararlı tracepoint'ler kullanılır (kırılgan dahili fonksiyon `kprobe`'ları yasaktır):

| Hook | Zorunluluk | Varsayılan | Toplanan Sabit Metaveri |
|---|---|---|---|
| `tp/sched/sched_process_fork` | Temel | Açık (eBPF etkinken) | `tgid`, `ppid`, `child_pid`, `uid/gid`, `cgroup_id`, `pid_ns_inum` |
| `tp/sched/sched_process_exec` | Temel | Açık (eBPF etkinken) | `tgid`, `ppid`, `comm[16]`, opt-in (`enable_exec_argv_summary = false`): `argv_total_len`, `argv_count`, `argv_hash_64` |
| `tp/sched/sched_process_exit` | Temel | Açık (eBPF etkinken) | `tgid`, `exit_code`, süreç yaşam süresi kapanışı |
| `tp/syscalls/sys_enter_renameat2` | Opsiyonel | Açık (`enable_rename_hook = true`) | `rename_flags`, `path_hint[16]` (kırpılmış taban ad/önek; tam yol yok). Çekirdekte yoksa uyarıyla atlanır. |
| `tp/syscalls/sys_enter_openat2` | Opsiyonel | Kapalı (`enable_open_write_hook = false`) | Yalnızca yazma niyeti (`O_WRONLY\|O_RDWR\|O_CREAT\|O_TRUNC`); salt-okunur açılışlar çekirdekte elenir. |
| `tp/syscalls/sys_enter_connect` | Opsiyonel (`ADR-012`) | Kapalı (`enable_net_connect_metadata = false`) | Yalnızca `AF_INET`/`AF_INET6`: `sa_family`, `dest_port`, `dest_ip_hash_64` (0 bayt yük/DNS). |

---

## 3. Ring Buffer Kapasitesi, Olay Kaybı ve Backpressure

- **Ölçümle seçilen varsayılan:** **`1 MiB`** (`1.048.576 B`, yapılandırılabilir 2'nin kuvveti `256 KiB..=4 MiB`).
- 10.000 olaylık boşaltılmamış patlama testinde (`docs/BENCHMARK_REPORT.md` §0): `256 KiB` 7.480, `512 KiB` 4.959 kayıt düşürürken **`1 MiB` 0 çekirdek kaybı** ile tüm patlamayı `7.00 MiB` süreç `VmHWM` içinde emmiştir.
- **Kayıp görünürlüğü (`SR-FAIL-04`):** Çekirdek `drop_count` per-CPU haritası veya kullanıcı alanı `BoundedRingQueue` arttığında:
  1. `EbpfPipelineHealth::telemetry_degraded = true` olur.
  2. `DetectionEngine` hattına `EventKind::QueueOverflow` (`dropped_before = delta`) enjekte edilir (otomatik `SUSPEND` engellenir).
  3. `IpcResponse::Status` içinde `ebpf_dropped_total`, `dropped_events_total`, `health = Degraded` ve `CYROWALL-E4001:ebpf_ringbuf_drops` görünür olarak raporlanır.
- **Çift olay tekilleştirme:** `EventDeduplicator` (`dedup_window_ms = 50`, `<= 4.096` LRU) `fanotify` ve `eBPF`'nin aynı `(tgid, kategori, path_hint)` için ürettiği örtüşen `rename`/`open` kayıtlarını birleştirir; böylece risk motoru çift puanlamaz (`ebpf_bench`: `1.000/1.000` örtüşen rename tekilleştirildi).

---

## 4. Ayrıcalık Kapsamı, Lisans ve Yaşam Döngüsü

- **En az yetki:** eBPF tracepoint yükleme ve okuma için Linux `5.8+` üzerinde **`CAP_BPF` + `CAP_PERFMON`** yeterlidir (`CAP_SYS_ADMIN` yalnızca `fanotify` `FAN_MARK_FILESYSTEM` için gerekir, `ADR-001`). `probe_ebpf_runtime()` `/proc/self/status` `CapEff` maskesini denetler.
- **ADR-009 lisans doğrulaması:** `bpf/cyrowall_telemetry.bpf.c` ve `bpf/cyrowall_abi.h` `SPDX-License-Identifier: Dual MIT/GPL` taşır. `verify_bpf_elf_license_and_sections` çalışma zamanında `license` bölümünün tam olarak `"Dual MIT/GPL"` olduğunu ve yalnızca izinli telemetri bölümleri içerdiğini yüklemeden önce doğrular.
- **Yükleme/çıkarma yaşam döngüsü:** `LibbpfCoreBackend::Drop` ve `EbpfCollector::unload()` kesin sırayla `ring_buffer__free` → tüm `bpf_link__destroy` → `bpf_object__close` → `dlclose` uygular; kısmi yükleme hatalarında da hiçbir link/FD sızmaz.

---

## 5. Çalışma Zamanı Teşhisleri ve Fallback Davranışı

`cyrowalld --probe` ve `cyrowallctl probe` eBPF hazırlık durumunu salt-okunur JSON olarak raporlar. Başarısızlıkta daemon çökmeden `fanotify`-only moda düşer:

| Durum | Hata Kodu (`degraded_reasons`) | Davranış |
|---|---|---|
| `--features ebpf` derlenmedi | `CYROWALL-E3002:ebpf_feature_disabled` | `fanotify`-only sürer |
| `optional_features.ebpf_telemetry = false` | *(varsayılan kapalı — degraded değil)* | `fanotify`-only sürer |
| Linux `< 5.8` | `CYROWALL-E3002:ebpf_kernel_unsupported_fallback` | `fanotify`-only sürer |
| `/sys/kernel/btf/vmlinux` yok | `CYROWALL-E3002:ebpf_btf_unavailable_fallback` | `fanotify`-only sürer |
| `lockdown = confidentiality` | `CYROWALL-E3002:ebpf_lockdown_confidentiality_fallback` | Lockdown kapatılmaz; `fanotify`-only sürer |
| `CAP_BPF` / `CAP_PERFMON` eksik | `CYROWALL-E3001:ebpf_missing_cap_bpf_perfmon` | `fanotify`-only sürer |
| ELF eksik / lisans uyumsuz / yasaklı bölüm | `CYROWALL-E3002:ebpf_invalid_elf_or_license` | Yükleme reddedilir; `fanotify`-only sürer |
| BPF verifier reddi (`EACCES`/`EINVAL`/`ENOMEM`) | `CYROWALL-E3002:ebpf_verifier_rejected` | Errno + özet loglanır; `fanotify`-only sürer |

---

## 6. Derleme ve VM Doğrulama Komutları

```bash
# 1. Fedora VM üzerinde CO-RE eBPF nesnesini derle ve ADR-009 lisansını doğrula
sudo dnf install clang llvm bpftool libbpf-devel
make -C bpf all

# 2. Tek kullanımlık Fedora VM'de verifier yükleme, temiz kaldırma ve Rust eBPF testleri
sudo ./scripts/run_vm_ebpf_matrix.sh

# 3. Sandbox'ta eBPF kapalı/açık ve ringbuf boyutlandırma benchmark'ı
cargo run --release --offline -p cyrowall-platform --features fanotify,ebpf --example ebpf_bench
```

### Doğrulama Kapsamı Notu
- **Sandbox'ta doğrulandı (Fedora 45, çekirdek `7.3.8`, `uid=1000`):** C/Rust 96-bayt & 104-bayt ABI eşleşmesi (`gcc -std=c11 -Werror`), ADR-009 ELF64 lisans/bölüm doğrulayıcı, 1.000 rastgele girdili fuzz-smoke, uyumluluk/fallback matrisi, canlı `cyrowalld --probe` ve `cyrowalld --observe-ms` fallback E2E, hacim filtreleri, ring buffer taşma/kayıp görünürlüğü, `fanotify`+`eBPF` çift-olay tekilleştirme, `unload()` yaşam döngüsü ve kapalı/açık performans benchmark'ı.
- **`VM-Pending` (tek kullanımlık Fedora VM koşusu gerekir):** `clang` + `bpftool` ile `bpf/cyrowall_telemetry.bpf.c` derlemesi ve gerçek çekirdek BPF verifier yükleme/attach testi (`scripts/run_vm_ebpf_matrix.sh`; sandbox'ta `clang`/`bpftool`/`CAP_BPF` bulunmaz ve host çekirdeğine yükleme yapılmaz).
