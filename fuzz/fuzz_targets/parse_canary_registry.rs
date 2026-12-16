#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = cyrowall_core::CanaryRegistry::from_json_bytes(data);
});
