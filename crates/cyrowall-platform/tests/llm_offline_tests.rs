#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Platform integration tests for the unprivileged offline local LLM subprocess adapter
//! (`Faz 11`, `SR-LLM-02..03`).
//!
//! All tests run strictly inside an isolated `tempfile` sandbox with synthetic local mock runner
//! scripts (zero network downloads, zero external models, zero host modifications).

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Serializes script-file creation against concurrent `fork()`/`execve()` in parallel test threads
/// so Linux never raises transient `ETXTBSY` on freshly written test scripts.
static SCRIPT_EXEC_LOCK: Mutex<()> = Mutex::new(());

use cyrowall_core::{
    CompressedIncidentDigest, ExplanationSource, FallbackReason, IncidentExplainerEngine,
    LlmBackendError, LlmInferenceRequest, LocalLlmBackend, LocalLlmConfig, LocalLlmRuntimeKind,
    Locale,
};
use cyrowall_events::AttributionConfidence;
use cyrowall_platform::{OfflineSubprocessLlmBackend, probe_local_llm_runtime};
use tempfile::TempDir;

fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    let mut f = File::create(&path).expect("create script");
    f.write_all(body.as_bytes()).expect("write script");
    let mut perms = fs::metadata(&path).expect("meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).expect("chmod");
    path
}

fn write_dummy_model(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, b"GGUF_SYNTHETIC_TEST_WEIGHTS").expect("write dummy model");
    path
}

fn sample_digest() -> CompressedIncidentDigest {
    CompressedIncidentDigest {
        schema_version: 1,
        incident_id: "inc-plat-1".to_owned(),
        status: "suspended".to_owned(),
        cyrowall_action: "SIGSTOP".to_owned(),
        risk_score: 88,
        risk_level: "Critical".to_owned(),
        confidence: AttributionConfidence::High,
        protected_root_label: "Documents".to_owned(),
        affected_file_count: 15,
        files_lost_before_stop: Some(2),
        is_open_suspended: true,
        pre_existing_stop_detected: false,
        stop_ownership: Some("cyrowall_owned".to_owned()),
        evasion_count: 0,
        fan_out_active_peers: 0,
        untrusted_process_comm: "sim_encrypt".to_owned(),
        exe_basename: Some("sim_encrypt".to_owned()),
        exe_deleted: false,
        exe_memfd: false,
        comm_spoofed: false,
        interpreter_name: None,
        namespace_isolation: None,
        lineage_depth: 1,
        evidence_total_count: 1,
        top_evidence: Vec::new(),
        attribution_flags: vec!["pidfd_verified".to_owned()],
        allowlist_suggestion_eligible: true,
    }
}

#[test]
fn offline_subprocess_passes_prompt_via_stdin_scrubs_env_and_never_puts_prompt_in_argv() {
    let _guard = SCRIPT_EXEC_LOCK.lock().expect("lock");
    let tmp = TempDir::new().expect("tempdir");
    let model = write_dummy_model(tmp.path(), "tiny.gguf");
    let runner = write_executable_script(
        tmp.path(),
        "mock_llm.sh",
        r#"#!/bin/sh
# Verify prompt is NOT in argv
for arg in "$@"; do
  case "$arg" in
    *UNTRUSTED_INCIDENT_METADATA_JSON*) echo "LEAK_IN_ARGV" >&2; exit 9 ;;
  esac
done
# Verify secret & proxy env vars were scrubbed and offline flags set
if [ -n "$AWS_SECRET_ACCESS_KEY" ] || [ -n "$HTTP_PROXY" ]; then
  echo "ENV_NOT_SCRUBBED" >&2
  exit 10
fi
if [ "$HF_HUB_OFFLINE" != "1" ] || [ "$CYROWALL_LLM_OFFLINE" != "1" ] || [ "$OLLAMA_HOST" != "disabled" ]; then
  echo "OFFLINE_ENV_MISSING" >&2
  exit 11
fi
# Read prompt from stdin
input="$(cat)"
case "$input" in
  *inc-plat-1*)
    echo "CyroWall paused sim_crypt in Documents after rapid file writes. Verify identity before resuming."
    ;;
  *)
    echo "PROMPT_MISSING_ON_STDIN" >&2
    exit 12
    ;;
esac
"#,
    );

    // Note: in restricted sandboxes without user-namespace `unshare`, `require_netns_isolation = false`
    // tests the subprocess execution, env scrubbing, and stdin transport directly.
    let cfg = LocalLlmConfig {
        runtime: LocalLlmRuntimeKind::CustomLocalCli,
        binary_path: Some(runner),
        model_path: Some(model),
        require_netns_isolation: false,
        timeout_ms: 3_000,
        ..LocalLlmConfig::default()
    };

    let backend = OfflineSubprocessLlmBackend::new(cfg.clone());
    let mut engine = IncidentExplainerEngine::new(true, cfg, backend);
    let exp = engine.explain(&sample_digest(), Locale::En, true, 1_000);
    assert!(
        matches!(exp.source, ExplanationSource::LocalLlmAdvisory { .. }),
        "expected LocalLlmAdvisory, got {:?}",
        exp.source
    );
    assert!(exp.summary_text.contains("sim_crypt"));
    assert!(exp.token_metrics.input_tokens_estimated <= 1024);
    assert!(exp.token_metrics.output_tokens_estimated <= 256);
}

#[test]
fn llama_cli_mode_uses_private_prompt_file_and_cleans_it_up() {
    let _guard = SCRIPT_EXEC_LOCK.lock().expect("lock");
    let tmp = TempDir::new().expect("tempdir");
    let model = write_dummy_model(tmp.path(), "qwen-test.gguf");
    let marker = tmp.path().join("seen_prompt_path.txt");
    let runner = write_executable_script(
        tmp.path(),
        "fake_llama_cli.sh",
        &format!(
            r#"#!/bin/sh
prompt_file=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-f" ]; then
    shift
    prompt_file="$1"
  fi
  shift
done
if [ -z "$prompt_file" ] || [ ! -f "$prompt_file" ]; then
  echo "MISSING_PROMPT_FILE" >&2
  exit 3
fi
printf "%s" "$prompt_file" > "{}"
echo "CyroWall suspended sim_crypt inside Documents after critical write burst; inspect before resume."
"#,
            marker.display()
        ),
    );

    let cfg = LocalLlmConfig {
        runtime: LocalLlmRuntimeKind::LlamaCli,
        binary_path: Some(runner),
        model_path: Some(model),
        require_netns_isolation: false,
        timeout_ms: 3_000,
        ..LocalLlmConfig::default()
    };

    let backend = OfflineSubprocessLlmBackend::new(cfg.clone());
    let mut engine = IncidentExplainerEngine::new(true, cfg, backend);
    let exp = engine.explain(&sample_digest(), Locale::En, true, 1_000);
    assert!(matches!(
        exp.source,
        ExplanationSource::LocalLlmAdvisory { .. }
    ));

    let seen_path = fs::read_to_string(&marker).expect("prompt path marker");
    assert!(
        !Path::new(&seen_path).exists(),
        "private temp prompt file '{seen_path}' must be zeroed and unlinked after exit"
    );
}

#[test]
fn timeout_oom_and_stdout_flood_are_handled_safely_with_deterministic_fallback() {
    let _guard = SCRIPT_EXEC_LOCK.lock().expect("lock");
    let tmp = TempDir::new().expect("tempdir");
    let model = write_dummy_model(tmp.path(), "tiny.gguf");

    // 1. Timeout: child sleeps 5s while deadline is 500ms -> killed & fallback.
    let slow_runner =
        write_executable_script(tmp.path(), "slow.sh", "#!/bin/sh\nsleep 5\necho late\n");
    let slow_cfg = LocalLlmConfig {
        runtime: LocalLlmRuntimeKind::CustomLocalCli,
        binary_path: Some(slow_runner),
        model_path: Some(model.clone()),
        require_netns_isolation: false,
        timeout_ms: 500,
        ..LocalLlmConfig::default()
    };
    let mut slow_engine = IncidentExplainerEngine::new(
        true,
        slow_cfg.clone(),
        OfflineSubprocessLlmBackend::new(slow_cfg),
    );
    let slow_res = slow_engine.explain(&sample_digest(), Locale::En, true, 1_000);
    assert_eq!(
        slow_res.source,
        ExplanationSource::DeterministicFallback {
            reason: FallbackReason::TimeoutExceeded
        }
    );

    // 2. Non-zero / simulated OOM exit -> deterministic fallback.
    let oom_runner =
        write_executable_script(tmp.path(), "oom.sh", "#!/bin/sh\necho oom >&2\nexit 137\n");
    let oom_cfg = LocalLlmConfig {
        runtime: LocalLlmRuntimeKind::CustomLocalCli,
        binary_path: Some(oom_runner),
        model_path: Some(model.clone()),
        require_netns_isolation: false,
        timeout_ms: 2_000,
        ..LocalLlmConfig::default()
    };
    let mut oom_engine = IncidentExplainerEngine::new(
        true,
        oom_cfg.clone(),
        OfflineSubprocessLlmBackend::new(oom_cfg),
    );
    let oom_res = oom_engine.explain(&sample_digest(), Locale::En, true, 1_000);
    assert_eq!(
        oom_res.source,
        ExplanationSource::DeterministicFallback {
            reason: FallbackReason::MemoryOrProcessFailed
        }
    );

    // 3. Stdout flood (> 100 KiB) -> bounded read (no pipe deadlock or OOM), truncated <= 256 tokens.
    let flood_runner = write_executable_script(
        tmp.path(),
        "flood.sh",
        "#!/bin/sh\ni=0\nwhile [ $i -lt 1500 ]; do\n  printf 'CyroWall observed writes in Documents. '\n  i=$((i + 1))\ndone\n",
    );
    let flood_cfg = LocalLlmConfig {
        runtime: LocalLlmRuntimeKind::CustomLocalCli,
        binary_path: Some(flood_runner),
        model_path: Some(model),
        require_netns_isolation: false,
        timeout_ms: 4_000,
        ..LocalLlmConfig::default()
    };
    let mut flood_engine = IncidentExplainerEngine::new(
        true,
        flood_cfg.clone(),
        OfflineSubprocessLlmBackend::new(flood_cfg),
    );
    let flood_res = flood_engine.explain(&sample_digest(), Locale::En, true, 1_000);
    assert!(matches!(
        flood_res.source,
        ExplanationSource::LocalLlmAdvisory { .. }
    ));
    assert!(flood_res.token_metrics.truncated_to_budget);
    assert!(flood_res.token_metrics.output_tokens_estimated <= 256);
}

#[test]
fn refuses_root_execution_and_enforces_netns_isolation_fail_closed() {
    let _guard = SCRIPT_EXEC_LOCK.lock().expect("lock");
    let tmp = TempDir::new().expect("tempdir");
    let model = write_dummy_model(tmp.path(), "tiny.gguf");
    let runner = write_executable_script(
        tmp.path(),
        "net_probe.sh",
        "#!/bin/sh\necho 'CyroWall offline probe summary for Documents incident.'\n",
    );

    let cfg = LocalLlmConfig {
        runtime: LocalLlmRuntimeKind::CustomLocalCli,
        binary_path: Some(runner),
        model_path: Some(model),
        require_netns_isolation: true,
        timeout_ms: 2_000,
        ..LocalLlmConfig::default()
    };

    // 1. Root execution is unconditionally refused (SR-LLM-02).
    let root_backend = OfflineSubprocessLlmBackend::new(cfg.clone()).with_effective_uid_override(0);
    let req = LlmInferenceRequest {
        prompt: "test".to_owned(),
        max_output_tokens: 64,
        timeout_ms: 2_000,
        max_memory_mib: 512,
        max_threads: 1,
    };
    assert!(matches!(
        root_backend.generate_explanation(&req),
        Err(LlmBackendError::PrivilegedContextRefused(_))
    ));

    // 2. Network namespace isolation: either succeeds isolated (on host with unshare -r -n) or
    //    fails closed cleanly with NetworkIsolationUnavailable -> deterministic fallback!
    let probe = probe_local_llm_runtime(true, &cfg);
    let backend = OfflineSubprocessLlmBackend::new(cfg.clone());
    let mut engine = IncidentExplainerEngine::new(true, cfg, backend);
    let exp = engine.explain(&sample_digest(), Locale::En, true, 1_000);

    if probe.netns_isolation_supported {
        assert!(matches!(
            exp.source,
            ExplanationSource::LocalLlmAdvisory { .. }
        ));
    } else {
        assert_eq!(
            exp.source,
            ExplanationSource::DeterministicFallback {
                reason: FallbackReason::NetworkIsolationUnavailable
            }
        );
    }
}
