#![no_main]

use cyrowall_platform::attribution::{
    detect_ld_preload_in_environ, parse_proc_cmdline, parse_proc_sessionid, parse_proc_stat_full,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_proc_cmdline(data);
    let _ = detect_ld_preload_in_environ(data);
    if let Ok(as_str) = std::str::from_utf8(data) {
        let _ = parse_proc_stat_full(as_str);
        let _ = parse_proc_sessionid(as_str);
    }
});
