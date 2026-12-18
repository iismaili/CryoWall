#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cyrowall_core::{
    CanaryRegistry, CompressedIncidentDigest, DIGEST_SCHEMA_VERSION, MAX_REGISTRY_JSON_BYTES,
    MAX_SNAPSHOT_CATALOG_BYTES, ReplayScenario, classify_magic_bytes, estimate_tokens,
    parse_and_migrate_config, parse_and_verify_journal_bytes, parse_snapshot_catalog_bytes,
    sanitize_and_verify_llm_output, scrub_llm_field, shannon_entropy_bits,
};
use cyrowall_events::{
    AttributionConfidence, EventEnvelope, IpcFrame, MAX_EVENT_JSON_BYTES, MAX_IPC_FRAME_BYTES,
};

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

    let sample_digest = CompressedIncidentDigest {
        schema_version: DIGEST_SCHEMA_VERSION,
        incident_id: "inc-fuzz".to_owned(),
        status: "suspended".to_owned(),
        cyrowall_action: "SIGSTOP".to_owned(),
        risk_score: 90,
        risk_level: "Critical".to_owned(),
        confidence: AttributionConfidence::High,
        protected_root_label: "Documents".to_owned(),
        affected_file_count: 10,
        files_lost_before_stop: Some(2),
        is_open_suspended: true,
        pre_existing_stop_detected: false,
        stop_ownership: Some("cyrowall_owned".to_owned()),
        evasion_count: 0,
        fan_out_active_peers: 0,
        untrusted_process_comm: "fuzz".to_owned(),
        exe_basename: Some("fuzz".to_owned()),
        exe_deleted: false,
        exe_memfd: false,
        comm_spoofed: false,
        interpreter_name: None,
        namespace_isolation: None,
        lineage_depth: 0,
        evidence_total_count: 0,
        top_evidence: Vec::new(),
        attribution_flags: Vec::new(),
        allowlist_suggestion_eligible: false,
    };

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
            let _ = scrub_llm_field(as_str, 128);
            let _ = estimate_tokens(as_str);
            let _ = sanitize_and_verify_llm_output(as_str, &sample_digest, 256);
        }
    }
}

/// Deterministic seeded mutation fuzzing campaign (`12-SERTLESTIRME-TEST/TODO.md` #4):
/// exercises `EventEnvelope`, `parse_and_migrate_config`, `IpcFrame` (JSON + length-prefixed),
/// `IncidentJournal`, `CanaryRegistry`, `SnapshotCatalog`, and `EbpfRecord` across 4,096 mutated
/// adversarial payloads with zero panics and bounded allocations.
#[test]
fn deterministic_mutation_fuzz_event_config_and_ipc_parsers() {
    use cyrowall_core::parse_raw_ebpf_record;

    let seeds: [&[u8]; 6] = [
        include_bytes!("../../../tests/fixtures/valid_file_event_v1.json"),
        include_bytes!("../../../tests/fixtures/valid_config_v1.toml"),
        include_bytes!("../../../tests/fixtures/valid_config_v0_legacy.toml"),
        include_bytes!("../../../tests/fixtures/valid_ipc_status_v1.json"),
        b"\x00\x00\x00\x20{\"schema_version\":1,\"request_id\":9,\"body\":{\"direction\":\"request\",\"payload\":{\"type\":\"get_status\"}}}",
        b"{\"schema_version\":1,\"request_id\":7,\"body\":{\"direction\":\"request\",\"payload\":{\"type\":\"request_mode_change\",\"target_mode\":\"SUSPEND\",\"user_confirmed\":true,\"suspend_risk_acknowledged\":true}}}",
    ];

    let mut state: u64 = 0x5EED_FA21_2026_1218;
    let next_u64 = |s: &mut u64| -> u64 {
        let mut x = *s;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *s = x;
        x
    };

    for iter in 0..4_096usize {
        let base = seeds[iter % seeds.len()];
        let mut buf = base.to_vec();
        let ops = (next_u64(&mut state) % 6) as usize + 1;
        for _ in 0..ops {
            let op = next_u64(&mut state) % 5;
            match op {
                0 if !buf.is_empty() => {
                    // Bit/byte flip
                    let idx = (next_u64(&mut state) as usize) % buf.len();
                    buf[idx] ^= (next_u64(&mut state) & 0xff) as u8;
                }
                1 if !buf.is_empty() => {
                    // Truncate
                    let new_len = (next_u64(&mut state) as usize) % buf.len();
                    buf.truncate(new_len);
                }
                2 => {
                    // Insert control/escape/null/UTF-8 bytes
                    let interesting = [
                        0x00u8, 0x1b, b'"', b'\\', b'{', b'}', b'[', b']', 0xff, b'\n',
                    ];
                    let b = interesting[(next_u64(&mut state) as usize) % interesting.len()];
                    let idx = if buf.is_empty() {
                        0
                    } else {
                        (next_u64(&mut state) as usize) % buf.len()
                    };
                    if buf.len() < MAX_IPC_FRAME_BYTES + 64 {
                        buf.insert(idx, b);
                    }
                }
                3 => {
                    // Prepend hostile big-endian length prefix for framed IPC parser
                    let fake_len = (next_u64(&mut state) as u32).to_be_bytes();
                    let mut framed = Vec::with_capacity(4 + buf.len());
                    framed.extend_from_slice(&fake_len);
                    framed.extend_from_slice(&buf);
                    let _ = IpcFrame::from_length_prefixed_bytes(&framed);
                }
                _ => {
                    // Splice bytes from another seed
                    let other = seeds[(next_u64(&mut state) as usize) % seeds.len()];
                    let take = ((next_u64(&mut state) as usize) % 64).min(other.len());
                    if buf.len() + take < MAX_EVENT_JSON_BYTES + 64 {
                        buf.extend_from_slice(&other[..take]);
                    }
                }
            }
        }

        let _ = EventEnvelope::from_json_bytes(&buf);
        let _ = IpcFrame::from_json_bytes(&buf);
        let _ = IpcFrame::from_length_prefixed_bytes(&buf);
        let _ = CanaryRegistry::from_json_bytes(&buf);
        let _ = ReplayScenario::from_json_bytes(&buf);
        let _ = parse_and_verify_journal_bytes(&buf);
        let _ = parse_snapshot_catalog_bytes(&buf);
        let _ = parse_raw_ebpf_record(&buf);
        if let Ok(text) = std::str::from_utf8(&buf) {
            let _ = parse_and_migrate_config(text);
        }
    }
}
