#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = cyrowall_core::parse_snapshot_catalog_bytes(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = cyrowall_platform::parse_mountinfo_btrfs_mounts(text);
        let _ = cyrowall_platform::parse_btrfs_subvolume_list_nested(text, Some("home"));
    }
});
