//! Reproducible Phase 11 benchmark for the incident explainer & optional local LLM adapter
//! (`docs/BENCHMARK_REPORT.md`, `11-YEREL-LLM/TODO.md`).
//!
//! Measures:
//! 1. Zero-token deterministic template rendering latency (p50/p95/p99, 0 tokens, 0 LLM RAM).
//! 2. Compressed digest + redaction guard + prompt assembly latency & measured token counts
//!    (typical incident vs dense 20-signal incident vs `<= 1024` input / `<= 256` output budget).
//! 3. Digest-hash cache hit latency (p50/p95/p99).
//! 4. Unprivileged offline subprocess adapter spawn + stdin/stdout + sanitizer round-trip latency
//!    using a local mock runner (measuring CyroWall adapter overhead independently of multi-GB
//!    model weight inference) and process RSS (`VmRSS` / `VmHWM`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Instant;

use cyrowall_core::{
    CompressedIncidentDigest, DisabledLlmBackend, EvidenceItem, IncidentExplainerEngine,
    IncidentStatus, LocalLlmConfig, LocalLlmRuntimeKind, Locale, PersistedProcessIdentity,
    ReconstructedIncident, RiskLevel, SignalCategory, SignalId, build_structured_prompt,
};
use cyrowall_events::AttributionConfidence;
use cyrowall_platform::OfflineSubprocessLlmBackend;
use tempfile::TempDir;

fn percentile_ns(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn read_proc_rss_kib() -> (u64, u64) {
    let raw = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut rss = 0u64;
    let mut hwm = 0u64;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    (rss, hwm)
}

fn build_synthetic_incident(evidence_count: usize) -> ReconstructedIncident {
    let mut evidence = Vec::with_capacity(evidence_count);
    for i in 0..evidence_count {
        evidence.push(EvidenceItem {
            signal: if i % 3 == 0 {
                SignalId::CanaryWriteOrDelete
            } else if i % 3 == 1 {
                SignalId::WriteBurst
            } else {
                SignalId::RenameDeleteRatio
            },
            category: SignalCategory::FileVelocity,
            raw_value: 20 + i as u64,
            points: 25,
            summary: format!(
                "burst event #{i} inside /home/tester/Documents/file_{i}.docx with high entropy"
            ),
        });
    }
    ReconstructedIncident {
        incident_id: format!("inc-bench-{evidence_count}"),
        status: IncidentStatus::Suspended,
        created_wall_time_ms: 1_765_000_000_000,
        updated_wall_time_ms: 1_765_000_004_000,
        target: Some(PersistedProcessIdentity {
            pid: 4242,
            uid: 1000,
            gid: 1000,
            start_time_ticks: 123_456,
            untrusted_comm: "sim_encrypt".to_owned(),
            exe_path_root_only: Some(PathBuf::from("/usr/local/bin/sim_encrypt")),
            exe_deleted: false,
            exe_memfd: false,
            exe_sha256: Some("a".repeat(64)),
            cgroup_path: Some("/user.slice/user-1000.slice".to_owned()),
            systemd_unit: Some("app-konsole.scope".to_owned()),
        }),
        cyrowall_action: "SIGSTOP".to_owned(),
        risk_score: 94,
        risk_level: RiskLevel::Critical,
        confidence: AttributionConfidence::High,
        protected_root_label: "Documents".to_owned(),
        affected_file_count: 24,
        pre_existing_stop_detected: false,
        fan_out_active_peers: 1,
        evasion_count: 0,
        re_suspend_attempts: 0,
        stop_latency_ns: Some(920_000),
        files_lost_before_stop: Some(3),
        signal_mechanism: None,
        evidence,
        sample_paths_root_only: vec!["/home/tester/Documents/secret.pdf".to_owned()],
        attribution_root_only: None,
        lineage_context: Vec::new(),
        notes: Vec::new(),
    }
}

fn main() {
    let typical = build_synthetic_incident(4);
    let dense = build_synthetic_incident(24);
    let typical_view = typical.to_redacted_view();
    let dense_view = dense.to_redacted_view();

    // 1. Deterministic template benchmark (5,000 iterations).
    let mut det_lat_ns = Vec::with_capacity(5_000);
    let mut det_engine =
        IncidentExplainerEngine::new(false, LocalLlmConfig::default(), DisabledLlmBackend);
    for i in 0..5_000u64 {
        let t0 = Instant::now();
        let digest = CompressedIncidentDigest::from_redacted_view(&typical_view);
        let exp = det_engine.explain(&digest, Locale::Tr, false, i * 10);
        std::hint::black_box(&exp);
        det_lat_ns.push(t0.elapsed().as_nanos() as u64);
    }
    det_lat_ns.sort_unstable();

    // 2. Digest compression + redaction + prompt build (5,000 iterations on dense 24-signal incident).
    let mut prompt_lat_ns = Vec::with_capacity(5_000);
    let mut dense_tokens = 0u32;
    for _ in 0..5_000 {
        let t0 = Instant::now();
        let digest = CompressedIncidentDigest::from_redacted_view(&dense_view);
        let prompt = build_structured_prompt(&digest, Locale::En, 1024, 256).expect("prompt");
        dense_tokens = prompt.estimated_input_tokens;
        std::hint::black_box(&prompt);
        prompt_lat_ns.push(t0.elapsed().as_nanos() as u64);
    }
    prompt_lat_ns.sort_unstable();
    let typical_digest = CompressedIncidentDigest::from_redacted_view(&typical_view);
    let typical_tokens = build_structured_prompt(&typical_digest, Locale::En, 1024, 256)
        .expect("typical prompt")
        .estimated_input_tokens;

    // 3. Offline subprocess adapter overhead (40 iterations with local mock POSIX runner) + cache hit (5,000).
    let tmp = TempDir::new().expect("tempdir");
    let model = tmp.path().join("bench.gguf");
    fs::write(&model, b"GGUF_BENCH_PLACEHOLDER").expect("write model");
    let runner = tmp.path().join("bench_runner.sh");
    {
        let mut f = File::create(&runner).expect("create runner");
        f.write_all(
            b"#!/bin/sh\ncat >/dev/null\necho 'CyroWall suspended sim_encrypt in Documents after critical canary and write burst signals. Verify process identity before resuming.'\n",
        )
        .expect("write runner");
        let mut perms = fs::metadata(&runner).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&runner, perms).expect("chmod");
    }

    let cfg = LocalLlmConfig {
        runtime: LocalLlmRuntimeKind::CustomLocalCli,
        binary_path: Some(runner),
        model_path: Some(model),
        require_netns_isolation: false,
        rate_limit_max_calls: 10,
        rate_limit_window_secs: 10,
        timeout_ms: 3_000,
        ..LocalLlmConfig::default()
    };

    let mut subproc_lat_ns = Vec::with_capacity(40);
    let mut output_tokens = 0u32;
    for i in 0..40u64 {
        let mut engine = IncidentExplainerEngine::new(
            true,
            cfg.clone(),
            OfflineSubprocessLlmBackend::new(cfg.clone()),
        );
        let t0 = Instant::now();
        let exp = engine.explain(&typical_digest, Locale::En, true, i * 1_000);
        subproc_lat_ns.push(t0.elapsed().as_nanos() as u64);
        output_tokens = exp.token_metrics.output_tokens_estimated;
    }
    subproc_lat_ns.sort_unstable();

    // 4. Digest-hash cache hit latency (5,000 iterations).
    let mut cache_engine =
        IncidentExplainerEngine::new(true, cfg.clone(), OfflineSubprocessLlmBackend::new(cfg));
    let _warm = cache_engine.explain(&typical_digest, Locale::En, true, 1_000);
    let mut cache_lat_ns = Vec::with_capacity(5_000);
    for i in 0..5_000u64 {
        let t0 = Instant::now();
        let exp = cache_engine.explain(&typical_digest, Locale::En, true, 2_000 + i);
        assert!(exp.cache_hit);
        std::hint::black_box(&exp);
        cache_lat_ns.push(t0.elapsed().as_nanos() as u64);
    }
    cache_lat_ns.sort_unstable();

    let (rss_kib, hwm_kib) = read_proc_rss_kib();
    println!("=== CyroWall Phase 11 Local LLM Explainer Benchmark ===");
    println!(
        "deterministic_template (n=5000, 0 tokens): p50={:.2} us, p95={:.2} us, p99={:.2} us",
        percentile_ns(&det_lat_ns, 0.50) as f64 / 1_000.0,
        percentile_ns(&det_lat_ns, 0.95) as f64 / 1_000.0,
        percentile_ns(&det_lat_ns, 0.99) as f64 / 1_000.0,
    );
    println!(
        "digest_compress_and_prompt (n=5000, dense 24->6 evidence): p50={:.2} us, p95={:.2} us, p99={:.2} us | tokens_in: typical={}/1024, dense={}/1024",
        percentile_ns(&prompt_lat_ns, 0.50) as f64 / 1_000.0,
        percentile_ns(&prompt_lat_ns, 0.95) as f64 / 1_000.0,
        percentile_ns(&prompt_lat_ns, 0.99) as f64 / 1_000.0,
        typical_tokens,
        dense_tokens,
    );
    println!(
        "offline_subprocess_adapter_overhead (n=40, mock runner, no GGUF weights): p50={:.2} ms, p95={:.2} ms, p99={:.2} ms | tokens_out={}/256",
        percentile_ns(&subproc_lat_ns, 0.50) as f64 / 1_000_000.0,
        percentile_ns(&subproc_lat_ns, 0.95) as f64 / 1_000_000.0,
        percentile_ns(&subproc_lat_ns, 0.99) as f64 / 1_000_000.0,
        output_tokens,
    );
    println!(
        "digest_hash_cache_hit (n=5000, llm_invocations={}): p50={:.2} us, p95={:.2} us, p99={:.2} us",
        cache_engine.llm_invocations,
        percentile_ns(&cache_lat_ns, 0.50) as f64 / 1_000.0,
        percentile_ns(&cache_lat_ns, 0.95) as f64 / 1_000.0,
        percentile_ns(&cache_lat_ns, 0.99) as f64 / 1_000.0,
    );
    println!(
        "process_memory: VmRSS={:.2} MiB, VmHWM={:.2} MiB",
        rss_kib as f64 / 1024.0,
        hwm_kib as f64 / 1024.0
    );
}
