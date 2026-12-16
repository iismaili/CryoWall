# ADR-009: Proje Lisansı ve eBPF/GPL Uyumu

- **Durum:** Kabul edildi (Kullanıcı onaylı — 2026-12-09)
- **İlgili fazlar:** Faz 00 (görev açılışı), Faz 02 (karar & onay), Faz 03 (`cargo-deny` politika uygulaması), Faz 08 (eBPF nesneleri), Faz 14 (lisans ve üçüncü taraf bildirimleri)

## Bağlam
CyroWall iki ana kod türünden oluşacaktır:
1. Kullanıcı alanında çalışan Rust daemon (`cyrowalld`), kullanıcı oturumu ajanı (`cyrowall-agent`) ve `cyrowallctl` CLI.
2. Faz 08'de opsiyonel olarak eklenecek çekirdek telemetri eBPF programları (`libbpf CO-RE`, ADR-002).

Linux çekirdeği eBPF doğrulayıcısı (verifier), `GPL`-uyumlu olmayan eBPF nesnelerinin GPL-only çekirdek yardımcı işlevlerini (`bpf_probe_read_*`, ringbuf/tracepoint yolları vb.) çağırmasını engeller. Ayrıca Rust ekosistemindeki bağımlılıkların büyük çoğunluğu `MIT OR Apache-2.0` lisanslıdır ve `GPL-2.0-only` ile `Apache-2.0` arasında lisans uyumsuzluğu vardır.

## Karar
1. **Kullanıcı alanı (Rust daemon, `cyrowall-agent`, `cyrowallctl`, paylaşılan kütüphaneler, betikler, belgeler):**
   - Lisans: **`MIT OR Apache-2.0`** (çift izin verici lisans — Rust ekosistemi standardı).
   - Repo kökünde `LICENSE-MIT` ve `LICENSE-APACHE` dosyaları yer alacak; `Cargo.toml` içinde `license = "MIT OR Apache-2.0"` tanımlanacaktır.
2. **Çekirdek alanı eBPF programları (`*.bpf.c` ve türetilen eBPF ELF nesneleri, Faz 08):**
   - Lisans: **`Dual MIT/GPL`** (`// SPDX-License-Identifier: Dual MIT/GPL` ve `char LICENSE[] SEC("license") = "Dual MIT/GPL";`).
   - Çekirdek eBPF kaynakları ayrı bir derleme birimi/dizin (`bpf/`) altında tutulur; paylaşılan ABI struct başlıkları (`events_abi.h`) `Dual MIT/GPL` (veya `MIT OR Apache-2.0`) olarak açıkça işaretlenir.
3. **Tedarik zinciri ve Fedora paketleme uyumu:**
   - Faz 03'te `deny.toml` (`cargo-deny`) izin verilen lisans listesi `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `Zlib` ile sınırlandırılır; copyleft/belirsiz lisanslı crate'lerin sessizce sızması engellenir (`SR-SC-01`).
   - Fedora RPM `.spec` `License:` alanı geçerli SPDX ifadesi olarak `(MIT OR Apache-2.0) AND (MIT OR GPL-2.0-only)` (eBPF etkin pakette) veya `MIT OR Apache-2.0` (eBPF'siz derlemede) biçiminde beyan edilir.

## Elenen Alternatifler
- **Tüm proje `GPL-3.0-or-later` + eBPF `Dual MIT/GPL`:** Güçlü copyleft sağlar ancak izin verici ekosistem uyumu ve kullanıcının seçtiği yönetişim modeli gereği elendi.
- **Tüm proje `GPL-2.0-only`:** `Apache-2.0`-only Rust crate'leriyle tek yönlü lisans çakışması yarattığı için elendi.
- **Yalnızca `Apache-2.0` (MIT olmadan):** Çoğu Rust crate'iyle uyumlu olsa da `MIT OR Apache-2.0` çift lisansı hem GPLv2 hem GPLv3 hem izin verici tüketicilerle en geniş uyumu sağladığı için tercih edildi.

## Sonuçlar
- `poc_ebpf_core.bpf.c` şablonu `SPDX-License-Identifier: Dual MIT/GPL` ile uyumlu oluşturuldu.
- Faz 03 `Cargo.toml` ve `deny.toml` bu karara göre kilitlenecektir.
