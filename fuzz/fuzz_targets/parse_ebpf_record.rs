#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = cyrowall_core::parse_raw_ebpf_record(data);
    let _ = cyrowall_platform::verify_bpf_elf_license_and_sections(data);
});
