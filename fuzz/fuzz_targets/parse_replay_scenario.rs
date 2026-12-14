#![no_main]

use koru_core::ReplayScenario;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = ReplayScenario::from_json_bytes(data);
});
