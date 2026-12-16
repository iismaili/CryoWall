#![no_main]

use cyrowall_platform::fanotify::parse_event_buffer;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_event_buffer(data);
});
