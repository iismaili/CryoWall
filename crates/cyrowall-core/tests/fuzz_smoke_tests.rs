#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cyrowall_core::{
    CanaryRegistry, MAX_REGISTRY_JSON_BYTES, MAX_SNAPSHOT_CATALOG_BYTES, ReplayScenario,
    classify_magic_bytes, parse_and_migrate_config, parse_and_verify_journal_bytes,
    parse_snapshot_catalog_bytes, shannon_entropy_bits,
};
use cyrowall_events::{EventEnvelope, IpcFrame, MAX_EVENT_JSON_BYTES, MAX_IPC_FRAME_BYTES};

/// Deterministic adversarial corpus verifying zero panics across all parsers
/// (`event`, `config`, `ipc`, `canary_registry`, `replay_scenario`, `entropy`).
/// Mirrors `fuzz/fuzz_targets/*.rs` on stable Rust.
#[test]
fn parsers_never_panic_on_adversarial_inputs() {
    let oversized_event = vec![b'x'; MAX_EVENT_JSON_BYTES + 128];
    let oversized_ipc = vec![b'y'; MAX_IPC_FRAME_BYTES + 128];
    let oversized_registry = vec![b'z'; MAX_REGISTRY_JSON_BYTES + 64];
    let oversized_catalog = vec![b's'; MAX_SNAPSHOT_CATALOG_BYTES + 64];
    let deep_json = format!("{}{}", "[".repeat(512), "]".repeat(512));
    let invalid_utf8: Vec<u8> = vec![0xff, 0xfe, 0x00, 0x1b, b'[', b'3', b'1', b'm'];

    let corpora: Vec<&[u8]> = vec![
        b"",
        b"{}",
        b"null",
        b"schema_version = 999\nmode = \"SUSPEND\"",
        b"schema_version = \"not_a_number\"",
        b"{\"schema_version\":1,\"sequence_id\":0,\"event\":{}}",
        b"{\"schema_version\":1,\"request_id\":1,\"body\":{\"direction\":\"request\",\"payload\":{\"type\":\"list_redacted_incidents\",\"limit\":255}}}",
        b"{\"schema_version\":1,\"request_id\":1,\"body\":{\"direction\":\"request\",\"payload\":{\"type\":\"request_resume\",\"incident_id\":\"\"}}}",
        b"{\"schema_version\":1,\"name\":\"\",\"category\":\"x\",\"description\":\"y\",\"expected\":{\"min_peak_level\":\"LOW\",\"max_peak_level\":\"LOW\",\"expect_action_eligible\":false},\"steps\":[]}",
        deep_json.as_bytes(),
        &invalid_utf8,
        &oversized_event,
        &oversized_ipc,
        &oversized_registry,
        &oversized_catalog,
    ];

    for sample in corpora {
        let _ = EventEnvelope::from_json_bytes(sample);
        let _ = IpcFrame::from_json_bytes(sample);
        let _ = IpcFrame::from_length_prefixed_bytes(sample);
        let _ = CanaryRegistry::from_json_bytes(sample);
        let _ = ReplayScenario::from_json_bytes(sample);
        let _ = parse_and_verify_journal_bytes(sample);
        let _ = parse_snapshot_catalog_bytes(sample);
        let _ = classify_magic_bytes(sample, Some("bin"));
        let _ = shannon_entropy_bits(&sample[..sample.len().min(4096)]);
        if let Ok(as_str) = std::str::from_utf8(sample) {
            let _ = parse_and_migrate_config(as_str);
        }
    }
}
