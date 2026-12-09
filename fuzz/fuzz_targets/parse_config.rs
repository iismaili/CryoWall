#![no_main]

use koru_core::parse_and_migrate_config;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        let _ = parse_and_migrate_config(raw);
    }
});
