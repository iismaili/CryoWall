#![no_main]

use cyrowall_core::parse_and_verify_journal_bytes;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_and_verify_journal_bytes(data);
});
