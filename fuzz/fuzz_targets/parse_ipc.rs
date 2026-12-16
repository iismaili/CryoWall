#![no_main]

use cyrowall_events::IpcFrame;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = IpcFrame::from_json_bytes(data);
    let _ = IpcFrame::from_length_prefixed_bytes(data);
});
