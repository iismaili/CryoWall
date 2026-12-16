//! Pure-Rust ELF64 eBPF object verifier (`ADR-009` license check + telemetry-only section audit).
//!
//! Runs strictly BEFORE passing any `.bpf.o` object to `libbpf` so malformed ELF headers,
//! missing/non-ADR-009 license strings, or non-telemetry program sections (e.g. `kprobe`,
//! `xdp`, `tc`, `cgroup`) are rejected deterministically with zero `unsafe` code.

use cyrowall_core::CyroWallError;
use serde::{Deserialize, Serialize};

/// Hard size cap on a compiled CO-RE `.bpf.o` ELF object (`4 MiB`).
pub const MAX_BPF_ELF_BYTES: usize = 4 * 1024 * 1024;

/// Maximum section headers parsed in an untrusted ELF file.
pub const MAX_ELF_SECTIONS: usize = 256;

/// Required `ADR-009` license string embedded in CyroWall BPF objects.
pub const REQUIRED_ADR009_LICENSE: &str = "Dual MIT/GPL";

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_REL: u16 = 1;
const EM_BPF: u16 = 247;
const SHF_EXECINSTR: u64 = 0x4;

/// Telemetry-only BPF program section prefixes permitted by `ADR-001` & `ADR-012`.
const ALLOWED_PROG_SECTION_PREFIXES: &[&str] = &[
    "tp/sched/",
    "tracepoint/sched/",
    "tp/syscalls/",
    "tracepoint/syscalls/",
    "raw_tp/",
    "fentry/",
    "lsm/",
];

/// Verified metadata extracted from a CyroWall CO-RE `.bpf.o` ELF object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedBpfElf {
    pub license: String,
    pub program_sections: Vec<String>,
    pub has_maps_section: bool,
}

/// Validates an ELF64 `EM_BPF` object against `ADR-009` (`Dual MIT/GPL`) and `ADR-001`
/// (telemetry-only tracepoint/fentry/lsm sections). Never panics on arbitrary fuzz input.
pub fn verify_bpf_elf_license_and_sections(bytes: &[u8]) -> Result<VerifiedBpfElf, CyroWallError> {
    if bytes.len() < 64 {
        return Err(elf_err("ELF object truncated (< 64-byte ELF64 header)"));
    }
    if bytes.len() > MAX_BPF_ELF_BYTES {
        return Err(elf_err("ELF object exceeds 4 MiB safety cap"));
    }
    if bytes.get(0..4) != Some(&ELF_MAGIC) {
        return Err(elf_err("invalid ELF magic bytes"));
    }
    if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return Err(elf_err("expected 64-bit little-endian ELF (ELF64 LSB)"));
    }

    let e_type = read_u16(bytes, 16)?;
    let e_machine = read_u16(bytes, 18)?;
    if e_type != ET_REL {
        return Err(elf_err("expected relocatable ELF object (ET_REL)"));
    }
    if e_machine != EM_BPF {
        return Err(elf_err("ELF machine architecture is not EM_BPF (247)"));
    }

    let e_shoff = read_u64(bytes, 40)? as usize;
    let e_shentsize = usize::from(read_u16(bytes, 58)?);
    let e_shnum = usize::from(read_u16(bytes, 60)?);
    let e_shstrndx = usize::from(read_u16(bytes, 62)?);

    if e_shentsize < 64 || e_shnum == 0 || e_shnum > MAX_ELF_SECTIONS {
        return Err(elf_err(
            "invalid or excessive ELF section header count/size",
        ));
    }
    if e_shstrndx >= e_shnum {
        return Err(elf_err("section header string table index out of bounds"));
    }

    let sh_table_bytes = e_shnum
        .checked_mul(e_shentsize)
        .ok_or_else(|| elf_err("section header table size overflow"))?;
    let sh_table_end = e_shoff
        .checked_add(sh_table_bytes)
        .ok_or_else(|| elf_err("section header table offset overflow"))?;
    if sh_table_end > bytes.len() {
        return Err(elf_err("section header table extends past EOF"));
    }

    // Locate `.shstrtab`
    let shstr_hdr_off = e_shoff + e_shstrndx * e_shentsize;
    let shstr_off = read_u64(bytes, shstr_hdr_off + 24)? as usize;
    let shstr_size = read_u64(bytes, shstr_hdr_off + 32)? as usize;
    let shstr_end = shstr_off
        .checked_add(shstr_size)
        .ok_or_else(|| elf_err(".shstrtab offset overflow"))?;
    let shstrtab = bytes
        .get(shstr_off..shstr_end)
        .ok_or_else(|| elf_err(".shstrtab extends past EOF"))?;

    let mut found_license: Option<String> = None;
    let mut program_sections = Vec::new();
    let mut has_maps_section = false;

    for idx in 0..e_shnum {
        let hdr = e_shoff + idx * e_shentsize;
        let sh_name = read_u32(bytes, hdr)? as usize;
        let sh_type = read_u32(bytes, hdr + 4)?;
        let sh_flags = read_u64(bytes, hdr + 8)?;
        let sh_offset = read_u64(bytes, hdr + 24)? as usize;
        let sh_size = read_u64(bytes, hdr + 32)? as usize;

        let name = read_c_str(shstrtab, sh_name, 128)
            .ok_or_else(|| elf_err("unterminated or out-of-bounds section name"))?;

        if name == "license" {
            let end = sh_offset
                .checked_add(sh_size)
                .ok_or_else(|| elf_err("license section offset overflow"))?;
            let sec_bytes = bytes
                .get(sh_offset..end)
                .ok_or_else(|| elf_err("license section extends past EOF"))?;
            let lic =
                read_c_str(sec_bytes, 0, 64).ok_or_else(|| elf_err("invalid license string"))?;
            found_license = Some(lic);
        } else if name == ".maps" || name == "maps" {
            has_maps_section = true;
        } else if (sh_flags & SHF_EXECINSTR) != 0
            && sh_type == 1
            && !name.is_empty()
            && name != ".text"
        {
            if !is_allowed_telemetry_section(&name) {
                return Err(CyroWallError::PlatformFeatureFallback(format!(
                    "disallowed non-telemetry eBPF section '{name}' rejected (ADR-001)"
                )));
            }
            program_sections.push(name);
        }
    }

    let license = found_license.ok_or_else(|| {
        CyroWallError::PlatformFeatureFallback(
            "eBPF ELF object is missing required `license` section (ADR-009)".to_owned(),
        )
    })?;

    if license != REQUIRED_ADR009_LICENSE {
        return Err(CyroWallError::PlatformFeatureFallback(format!(
            "eBPF ELF license '{license}' does not match required ADR-009 license '{REQUIRED_ADR009_LICENSE}'"
        )));
    }

    if program_sections.is_empty() {
        return Err(elf_err(
            "eBPF ELF object contains no telemetry program sections",
        ));
    }

    Ok(VerifiedBpfElf {
        license,
        program_sections,
        has_maps_section,
    })
}

fn is_allowed_telemetry_section(name: &str) -> bool {
    ALLOWED_PROG_SECTION_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn elf_err(msg: &str) -> CyroWallError {
    CyroWallError::PlatformFeatureFallback(format!("invalid eBPF ELF: {msg}"))
}

fn read_u16(bytes: &[u8], off: usize) -> Result<u16, CyroWallError> {
    let s = bytes
        .get(off..off + 2)
        .ok_or_else(|| elf_err("truncated u16"))?;
    let arr: [u8; 2] = s.try_into().map_err(|_| elf_err("bad u16"))?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32, CyroWallError> {
    let s = bytes
        .get(off..off + 4)
        .ok_or_else(|| elf_err("truncated u32"))?;
    let arr: [u8; 4] = s.try_into().map_err(|_| elf_err("bad u32"))?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64(bytes: &[u8], off: usize) -> Result<u64, CyroWallError> {
    let s = bytes
        .get(off..off + 8)
        .ok_or_else(|| elf_err("truncated u64"))?;
    let arr: [u8; 8] = s.try_into().map_err(|_| elf_err("bad u64"))?;
    Ok(u64::from_le_bytes(arr))
}

fn read_c_str(table: &[u8], offset: usize, max_len: usize) -> Option<String> {
    let tail = table.get(offset..)?;
    let bounded = &tail[..tail.len().min(max_len)];
    let nul = bounded
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(bounded.len());
    let s = std::str::from_utf8(&bounded[..nul]).ok()?;
    Some(s.to_owned())
}

/// Synthesizes a minimal valid ELF64 `EM_BPF` object in memory for deterministic verifier tests.
pub fn build_synthetic_bpf_elf(license: Option<&str>, prog_sections: &[&str]) -> Vec<u8> {
    let mut shstrtab = Vec::new();
    shstrtab.push(0); // index 0 = ""
    let shstrtab_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");

    let maps_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".maps\0");

    let license_name_off = if license.is_some() {
        let off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b"license\0");
        Some(off)
    } else {
        None
    };

    let mut prog_name_offs = Vec::with_capacity(prog_sections.len());
    for sec in prog_sections {
        prog_name_offs.push(shstrtab.len() as u32);
        shstrtab.extend_from_slice(sec.as_bytes());
        shstrtab.push(0);
    }

    let mut blob = vec![0u8; 64]; // ELF64 header placeholder
    let shstr_data_off = blob.len() as u64;
    blob.extend_from_slice(&shstrtab);

    let maps_data_off = blob.len() as u64;
    blob.extend_from_slice(&[0u8; 16]);

    let license_data = license.map(|l| {
        let off = blob.len() as u64;
        blob.extend_from_slice(l.as_bytes());
        blob.push(0);
        (off, (l.len() + 1) as u64)
    });

    let mut prog_data_offs = Vec::with_capacity(prog_sections.len());
    for _ in prog_sections {
        let off = blob.len() as u64;
        // Minimal 8-byte BPF exit instruction (`0x95 00 ...`)
        blob.extend_from_slice(&[0x95, 0, 0, 0, 0, 0, 0, 0]);
        prog_data_offs.push(off);
    }

    // Align section header table to 8 bytes
    while !blob.len().is_multiple_of(8) {
        blob.push(0);
    }
    let shoff = blob.len() as u64;

    let mut sections: Vec<[u8; 64]> = Vec::new();
    // Section 0: NULL
    sections.push([0u8; 64]);
    // Section 1: .shstrtab (SHT_STRTAB = 3)
    sections.push(make_shdr(
        shstrtab_name_off,
        3,
        0,
        shstr_data_off,
        shstrtab.len() as u64,
    ));
    // Section 2: .maps (SHT_PROGBITS = 1)
    sections.push(make_shdr(maps_name_off, 1, 0x3, maps_data_off, 16));
    // Optional license section
    if let (Some(name_off), Some((data_off, data_len))) = (license_name_off, license_data) {
        sections.push(make_shdr(name_off, 1, 0x2, data_off, data_len));
    }
    // Program sections (SHT_PROGBITS = 1, SHF_ALLOC | SHF_EXECINSTR = 0x6)
    for (name_off, data_off) in prog_name_offs.into_iter().zip(prog_data_offs) {
        sections.push(make_shdr(name_off, 1, 0x6, data_off, 8));
    }

    let shnum = sections.len() as u16;
    for s in &sections {
        blob.extend_from_slice(s);
    }

    // Populate ELF64 header
    blob[0..4].copy_from_slice(&ELF_MAGIC);
    blob[4] = ELFCLASS64;
    blob[5] = ELFDATA2LSB;
    blob[6] = 1; // EV_CURRENT
    blob[16..18].copy_from_slice(&ET_REL.to_le_bytes());
    blob[18..20].copy_from_slice(&EM_BPF.to_le_bytes());
    blob[20..24].copy_from_slice(&1u32.to_le_bytes());
    blob[40..48].copy_from_slice(&shoff.to_le_bytes());
    blob[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    blob[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    blob[60..62].copy_from_slice(&shnum.to_le_bytes());
    blob[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx = 1

    blob
}

fn make_shdr(sh_name: u32, sh_type: u32, sh_flags: u64, sh_offset: u64, sh_size: u64) -> [u8; 64] {
    let mut s = [0u8; 64];
    s[0..4].copy_from_slice(&sh_name.to_le_bytes());
    s[4..8].copy_from_slice(&sh_type.to_le_bytes());
    s[8..16].copy_from_slice(&sh_flags.to_le_bytes());
    s[24..32].copy_from_slice(&sh_offset.to_le_bytes());
    s[32..40].copy_from_slice(&sh_size.to_le_bytes());
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_adr009_dual_mit_gpl_telemetry_bpf_elf() {
        let elf = build_synthetic_bpf_elf(
            Some("Dual MIT/GPL"),
            &[
                "tp/sched/sched_process_fork",
                "tp/sched/sched_process_exec",
                "tp/sched/sched_process_exit",
                "tp/syscalls/sys_enter_renameat2",
            ],
        );
        let verified = verify_bpf_elf_license_and_sections(&elf).expect("valid ADR-009 ELF");
        assert_eq!(verified.license, "Dual MIT/GPL");
        assert_eq!(verified.program_sections.len(), 4);
        assert!(verified.has_maps_section);
    }

    #[test]
    fn rejects_non_adr009_license_or_disallowed_program_section() {
        let bad_lic =
            build_synthetic_bpf_elf(Some("Proprietary"), &["tp/sched/sched_process_exec"]);
        assert!(verify_bpf_elf_license_and_sections(&bad_lic).is_err());

        let missing_lic = build_synthetic_bpf_elf(None, &["tp/sched/sched_process_exec"]);
        assert!(verify_bpf_elf_license_and_sections(&missing_lic).is_err());

        let disallowed_sec = build_synthetic_bpf_elf(Some("Dual MIT/GPL"), &["kprobe/vfs_write"]);
        assert!(verify_bpf_elf_license_and_sections(&disallowed_sec).is_err());
    }
}
