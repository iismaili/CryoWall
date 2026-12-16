# ADR-002: eBPF Yığını Seçimi — `libbpf CO-RE` vs `Aya`

- **Durum:** Önerildi (Ön karar) — Fedora VM derleme/yükleme kıyaslaması (`VM-Pending`) ve kullanıcı onayı bekliyor
- **Tarih:** 2026-12-09
- **İlgili gereksinimler:** `README.md` §3, `ADR-001`, `ADR-009`, `SR-FAIL-04`, `SR-SC-01`

## Bağlam
Faz 08'de opsiyonel çekirdek telemetrisi (`sched_process_exec`, `sched_process_exit`, `sys_enter_renameat2` + ring buffer) eklenecektir. İki aday değerlendirilmiştir:
1. **`libbpf CO-RE` + Rust binding (`libbpf-rs` / `libbpf-cargo` + minimal C `.bpf.c`)**
2. **`Aya` (tamamen Rust ile yazılmış eBPF çekirdek + kullanıcı alanı yığını)**

## Karşılaştırma

| Ölçüt | `libbpf CO-RE` (`libbpf-rs` + C `.bpf.c`) | `Aya` (Saf Rust eBPF) |
|---|---|---|
| **Fedora RPM paketleme & derleme zinciri (Faz 13)** | Fedora standart depolarındaki `clang`, `bpftool` ve `libbpf-devel` ile **stable Rust** üzerinde doğrudan derlenir. | Çekirdek programı derlemek için `bpf-linker` ve çoğu sürümde `rust-nightly` (`build-std`) gerektirir; Fedora offline RPM build zincirinde sürtünme yaratır. |
| **CO-RE / BTF olgunluğu** | Linux çekirdeği üst akışının (upstream) referans CO-RE kütüphanesi; `vmlinux.h` + `BPF_CORE_READ` en yüksek uyumluluk. | BTF/CO-RE desteği hızla gelişse de kenar çekirdek yapılarında `aya-tool` / `bindgen` bakımı gerekir. |
| **Lisans & GPL verifier uyumu (`ADR-009`)** | `.bpf.c` ayrı derleme birimi olarak `SPDX-License-Identifier: Dual MIT/GPL` ve `SEC("license")` ile açıkça ayrılır; Rust kullanıcı alanı saf `MIT OR Apache-2.0` kalır. | Mümkün ancak aynı Cargo workspace içinde çekirdek/kullanıcı alanı lisans sınırının dikkatle ayrılması gerekir. |
| **Bellek güvenliği (çekirdek kodu)** | Çekirdek kodu C'dir; ancak **~60–120 satırlık** salt-telemetri sabit-boyutlu ringbuf kodu + Linux eBPF verifier koruması yüzeyi çok dar tutar. | Rust derleme zamanı kontrolleri avantaj sağlar. |
| **Sistem bağımlılığı** | Sistem `libbpf` (veya statik) + `clang`/`bpftool` (yalnızca derleme zamanı; çalışma zamanında yalnızca `libbpf.so` veya gömülü nesne). | Harici C kütüphanesi gerektirmez (`libbpf` yok). |

## Karar (Ön Tercih)
**`libbpf CO-RE` (`libbpf-rs` + minimal C `.bpf.c`, `poc_ebpf_core.bpf.c` şablonu)** seçilmesi önerilir.

### Gerekçe
- CyroWall'un birincil hedefi **Fedora Workstation RPM paketlemesi** (Faz 13) ve **minimal, denetlenebilir tedarik zinciri**dir (`SR-SC-01`). Stable Rust + Fedora'nın resmi `clang`/`bpftool`/`libbpf-devel` paketleriyle tekrarlanabilir (reproducible) derleme `libbpf CO-RE` ile doğrudan mümkündür.
- CyroWall'un eBPF programı bilerek çok dar ve salt telemetri amaçlıdır (`poc_ebpf_core.bpf.c`: ~70 satır, sıfır karmaşık ayrıştırıcı). Bu dar yüzeyde `libbpf` CO-RE'nin çekirdek uyumluluğu ve Fedora paketleme basitliği, `Aya`'nın saf-Rust avantajından ağır basar.

## Elenen Alternatif
- **`Aya`:** Saf Rust tutarlılığı çekici olsa da `bpf-linker`/nightly derleme gereksinimi Fedora offline RPM paketlemesi ve kararlı CI (`Faz 03/13`) açısından ek bakım maliyeti getirdiği için elenmesi önerilir. *(Not: Tek kullanımlık Fedora VM üzerinde `poc_ebpf_core.bpf.c` yükleme testi tamamlandığında bu ön karar kesinleştirilecektir.)*

## Sonuçlar
- Faz 03 Rust workspace'i eBPF derlemesini zorunlu kılmaz; Faz 08'de `ebpf` Cargo feature bayrağı (`default = []`) arkasında opsiyonel olarak eklenir.
- `poc_ebpf_core.bpf.c` `Dual MIT/GPL` lisanslı ayrı bir derleme birimidir (`ADR-009`).
