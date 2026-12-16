#![no_main]

use cyrowall_events::EventEnvelope;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = EventEnvelope::from_json_bytes(data);
});
