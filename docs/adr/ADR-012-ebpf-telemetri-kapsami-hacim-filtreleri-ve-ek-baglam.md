# ADR-012 — Opsiyonel eBPF Telemetri Kapsamı, Çekirdek Hacim Filtreleri ve Sabit Boyutlu Ek Bağlam

- **Durum:** Önerildi (Faz 08 uygulandı ve sandbox testleri/benchmark'larıyla doğrulandı; canlı VM verifier koşusu ve kullanıcı onayı bekliyor)
- **Tarih:** 2026-12-16
- **İlgili gereksinimler:** `ADR-001`, `ADR-002`, `ADR-009`, `ADR-011`, `SR-ATTR-01..04`, `SR-FAIL-04`, `SR-SC-01`, `DH-01..04`
- **İlgili belgeler:** [EBPF_SUPPORT.md](../EBPF_SUPPORT.md) · [DATA_HANDLING.md](../DATA_HANDLING.md) · [SUPPORT_MATRIX.md](../SUPPORT_MATRIX.md)

---

## 1. Bağlam

Faz 06 (`ADR-011`) sonrasında kısa ömürlü alt süreçler `fanotify` olayı işlenmeden sonlanabildiği için `/proc/<pid>` okuması `UNKNOWN` dönebilmektedir. Faz 08'de eklenen opsiyonel `libbpf CO-RE` telemetri katmanı (`bpf/cyrowall_telemetry.bpf.c`), `sched_process_{fork,exec,exit}` yaşam döngüsü olaylarına ek olarak şu iki tasarım sorusunu netleştirmek zorundadır:

1. Kaynak atfını güçlendirmek için hangi ek çekirdek bağlamı (`exec` argümanları, `connect` ağ olayı) **gizlilik ilkelerini (`DH-01`, `DH-04`, KVKK/GDPR) ihlal etmeden** toplanabilir?
2. Yoğun masaüstü yükünde ring buffer taşmasını önlemek için çekirdekte hangi hacim filtreleri uygulanmalı ve politika kararlarının BPF'e sızması nasıl engellenmelidir?

---

## 2. Alınan Kararlar

### 2.1 Sabit Boyutlu, Sürümlü 96-Bayt ABI (`CYROWALL_EBPF_ABI_VERSION = 1`)
- Çekirdekten kullanıcı alanına yalnızca sabit **96 baytlık** `struct cyrowall_ebpf_event_v1` (`bpf/cyrowall_abi.h` ↔ `RawEbpfRecordV1`) taşınır.
- Dosya içeriği, kullanıcı `read`/`write` tamponları, tam dosya yolları, ham komut satırı (`argv`) metinleri ve ağ paket yükleri **0 bayt** kopyalanır.

### 2.2 Opsiyonel Kaynak Atfı Ek Bağlamı (Varsayılan KAPALI)
İki ek bağlam alanı açık yapılandırma (`[ebpf]`) ile açılabilir ve varsayılan olarak **`false`** durumundadır:
1. **`enable_exec_argv_summary` (`sched_process_exec`):**
   - Ham `argv` dizgesi asla ring buffer'a yazılmaz (parola/token/API anahtarı sızıntısını önlemek için `DH-04`).
   - Yalnızca sabit boyutlu **`argv_total_len: u32`**, **`argv_count: u32`** ve ilk `≤ 32` baytın çekirdek içi **64-bit FNV-1a özeti (`argv_hash_64: u64`)** ile kırpılma bayrağı toplanır.
   - Bu özet aynı kısa ömürlü betiğin/komutun tekrarlı çalıştırılmasını korele etmek için yeterlidir; gizli argüman değerlerini açığa çıkarmaz.
2. **`enable_net_connect_metadata` (`sys_enter_connect`):**
   - Yalnızca `AF_INET` / `AF_INET6` bağlantı denemelerinde **`sa_family: u32`**, **`dest_port: u16`** ve hedef IP adresinin **64-bit FNV-1a özeti (`dest_ip_hash_64: u64`)** kaydedilir (`AF_UNIX`/`AF_NETLINK` gürültüsü çekirdekte elenir).
   - Ham IP adresi, DNS sorgusu, TLS SNI veya paket yükü toplanmaz; amaç yalnızca şüpheli toplu dosya şifrelemesiyle eşzamanlı dış bağlantı ipucunu (`double-extortion` bağlamı) işaretlemektir.

### 2.3 Çekirdek İçi Hacim Filtreleri (Yalnızca Gürültü Azaltma — Politika YOK)
- `filter_cfg` (`BPF_MAP_TYPE_ARRAY`, 104 bayt) yalnızca hacim azaltıcı 4 deterministik süzgeç taşır:
  1. `exclude_self_tgid`: `cyrowalld` sürecinin kendi sistem çağrılarını eler (geri besleme döngüsünü önler).
  2. `filter_pid_ns_inum`: İsteğe bağlı PID namespace süzgeci (`0` = tümü).
  3. `cgroup_ids[8]` + dışlama/dahil etme bayrağı: Gürültülü sistem cgroup'larını çekirdekte eler.
  4. `path_prefix[16]` (`≤ 15` bayt): `renameat2`/`openat2` için opsiyonel taban ad/önek süzgeci; `openat2` ayrıca salt-okunur (`!(O_WRONLY|O_RDWR|O_CREAT|O_TRUNC)`) açılışları çekirdekte eler.
- Elenen her olay `filtered_count` per-CPU sayacına işlenir (şeffaflık). **Risk skorlama, eşik kontrolü, allowlist kararı veya süreç sinyali (`bpf_send_signal`) BPF içinde kesinlikle yasaktır (`ADR-001`).**

### 2.4 Dinamik `libbpf.so.1` Yükleme ve Ön-Doğrulama (`ADR-002`, `ADR-009`, `SR-SC-01`)
- Kullanıcı alanı `--features ebpf` etkin olduğunda sistemdeki `libbpf.so.1`'i `dlopen` ile bağlar; böylece Cargo tedarik zincirine yeni harici C/Rust crate eklenmez (`cargo deny`/`cargo audit` 0 yeni bağımlılık).
- Herhangi bir `.bpf.o` nesnesi `libbpf`'e verilmeden önce saf-Rust ELF64 doğrulayıcısı (`verify_bpf_elf_license_and_sections`) çalıştırılır: yalnızca `EM_BPF`, `Dual MIT/GPL` lisans dizesi (`ADR-009`) ve salt-telemetri tracepoint/fentry/lsm bölümleri kabul edilir (`kprobe`, `xdp`, `tc`, `cgroup` bölümleri reddedilir).

---

## 3. Sonuçlar ve Değiş-Tokuşlar
- **Artılar:** Sıfır yeni Cargo bağımlılığı; ham komut satırı/ağ yükü toplamadan kısa ömürlü süreç korelasyonu; ölçümle doğrulanmış `1 MiB` ring buffer ve çekirdek hacim filtreleriyle düşük taşma riski.
- **Sınırlar:** Tek başına eBPF kayıtları `pidfd`/`start_time_ticks` içermediğinden `AttributionConfidence::Low` ile sınırlıdır ve asla tek başına otomatik `SUSPEND` tetiklemez (`is_action_eligible() == false`).
