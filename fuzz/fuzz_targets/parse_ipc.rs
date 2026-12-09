#![no_main]

use koru_events::IpcFrame;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = IpcFrame::from_json_bytes(data);
});
