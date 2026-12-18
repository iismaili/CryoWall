//! Unprivileged, strictly-offline local LLM subprocess adapter (`Faz 11`, `ADR-014`, `SR-LLM-02`).
//!
//! Security & privacy invariants:
//! - **Zero network sockets or HTTP clients:** communicates solely via local stdin/stdout (or a
//!   `0600` private temporary prompt file for `llama-cli`, zeroed and unlinked immediately on exit).
//! - **Prompt never appears in `argv` / `/proc/<pid>/cmdline`.**
//! - **Refuses privileged execution (`euid == 0`):** `cyrowalld` never spawns an LLM as root.
//! - **Environment scrubbed (`env_clear()`):** strips proxies, API keys, and host credentials;
//!   sets `HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`, `OLLAMA_HOST=disabled`, `NO_COLOR=1`.
//! - **Optional Linux network-namespace isolation (`unshare -r -n`):** when `require_netns_isolation`
//!   is `true` (default), wraps execution inside an empty network namespace and fails closed to
//!   [`LlmBackendError::NetworkIsolationUnavailable`] if the host/sandbox disallows unsharing.
//! - **Hard wall-clock timeout + bounded stdout read (`16 KiB` cap) + `prlimit` memory/CPU cap.**

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use cyrowall_core::{
    LlmBackendError, LlmInferenceRequest, LlmRawResponse, LocalLlmBackend, LocalLlmConfig,
    LocalLlmRuntimeKind, validate_offline_local_path,
};
use serde::Serialize;

use crate::ipc::current_effective_uid;

/// Hard cap on raw stdout bytes read from a local LLM subprocess (prevents memory blowup).
pub const MAX_RAW_LLM_STDOUT_BYTES: usize = 16_384;

/// Hard cap on stderr bytes read for diagnostic error reporting.
pub const MAX_RAW_LLM_STDERR_BYTES: usize = 2_048;

/// Non-invasive runtime readiness probe result for the optional local LLM adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalLlmRuntimeProbe {
    pub feature_enabled: bool,
    pub runtime: LocalLlmRuntimeKind,
    pub binary_present: bool,
    pub model_present: bool,
    pub unshare_binary_present: bool,
    pub netns_isolation_supported: bool,
    pub prlimit_binary_present: bool,
    pub running_as_root: bool,
    pub ready_offline: bool,
    pub status_note: String,
}

/// Probes local offline LLM readiness without making any network calls or loading model weights.
pub fn probe_local_llm_runtime(
    feature_enabled: bool,
    config: &LocalLlmConfig,
) -> LocalLlmRuntimeProbe {
    let running_as_root = current_effective_uid() == 0;
    let unshare_path = find_system_tool("unshare");
    let prlimit_path = find_system_tool("prlimit");
    let netns_supported = unshare_path
        .as_deref()
        .is_some_and(probe_unshare_netns_works);

    let binary_present = config
        .binary_path
        .as_deref()
        .is_some_and(is_safe_executable_file);
    let model_present = config
        .model_path
        .as_deref()
        .is_some_and(is_safe_regular_file);

    let (ready_offline, status_note) = if !feature_enabled {
        (
            false,
            "disabled_by_default (deterministic zero-token template active)".to_owned(),
        )
    } else if running_as_root {
        (
            false,
            "refused_under_root (local LLM must run unprivileged, never as root)".to_owned(),
        )
    } else if !binary_present {
        (
            false,
            "runtime_binary_missing (fallback to deterministic template)".to_owned(),
        )
    } else if !model_present {
        (
            false,
            "local_model_missing (fallback to deterministic template)".to_owned(),
        )
    } else if config.require_netns_isolation && !netns_supported {
        (
            false,
            "netns_isolation_unavailable (fail-closed fallback to deterministic template)"
                .to_owned(),
        )
    } else {
        (true, "ready_offline_on_demand".to_owned())
    };

    LocalLlmRuntimeProbe {
        feature_enabled,
        runtime: config.runtime,
        binary_present,
        model_present,
        unshare_binary_present: unshare_path.is_some(),
        netns_isolation_supported: netns_supported,
        prlimit_binary_present: prlimit_path.is_some(),
        running_as_root,
        ready_offline,
        status_note,
    }
}

/// Offline local CLI subprocess implementation of [`LocalLlmBackend`].
#[derive(Debug, Clone)]
pub struct OfflineSubprocessLlmBackend {
    config: LocalLlmConfig,
    /// Optional explicit UID override for deterministic unit testing of root refusal.
    effective_uid_override: Option<u32>,
}

impl OfflineSubprocessLlmBackend {
    pub fn new(config: LocalLlmConfig) -> Self {
        Self {
            config,
            effective_uid_override: None,
        }
    }

    /// Test helper for verifying root-refusal without actually running as root.
    pub fn with_effective_uid_override(mut self, uid: u32) -> Self {
        self.effective_uid_override = Some(uid);
        self
    }

    fn effective_uid(&self) -> u32 {
        self.effective_uid_override
            .unwrap_or_else(current_effective_uid)
    }
}

impl LocalLlmBackend for OfflineSubprocessLlmBackend {
    fn generate_explanation(
        &self,
        request: &LlmInferenceRequest,
    ) -> Result<LlmRawResponse, LlmBackendError> {
        // SR-LLM-02: Never execute an LLM runtime as root.
        if self.effective_uid() == 0 {
            return Err(LlmBackendError::PrivilegedContextRefused(
                "local LLM execution is forbidden under euid=0; run unprivileged".to_owned(),
            ));
        }

        let bin_path = self.config.binary_path.as_deref().ok_or_else(|| {
            LlmBackendError::RuntimeUnavailable("llm.binary_path is not configured".to_owned())
        })?;
        let model_path = self.config.model_path.as_deref().ok_or_else(|| {
            LlmBackendError::ModelMissing("llm.model_path is not configured".to_owned())
        })?;

        validate_offline_local_path(bin_path, "llm.binary_path")
            .map_err(|e| LlmBackendError::RuntimeUnavailable(e.to_string()))?;
        validate_offline_local_path(model_path, "llm.model_path")
            .map_err(|e| LlmBackendError::ModelMissing(e.to_string()))?;

        if !is_safe_executable_file(bin_path) {
            return Err(LlmBackendError::RuntimeUnavailable(format!(
                "local runtime binary '{}' is missing, non-regular, or not executable",
                bin_path.display()
            )));
        }
        if !is_safe_regular_file(model_path) {
            return Err(LlmBackendError::ModelMissing(format!(
                "local model file '{}' is missing, empty, or not a regular file",
                model_path.display()
            )));
        }

        let unshare_bin = if self.config.require_netns_isolation {
            let path = find_system_tool("unshare").ok_or_else(|| {
                LlmBackendError::NetworkIsolationUnavailable(
                    "`unshare` binary not found; refusing unisolated LLM execution".to_owned(),
                )
            })?;
            if !probe_unshare_netns_works(&path) {
                return Err(LlmBackendError::NetworkIsolationUnavailable(
                    "`unshare -r -n` is unavailable in this environment; fail-closed fallback"
                        .to_owned(),
                ));
            }
            Some(path)
        } else {
            None
        };

        let prlimit_bin = find_system_tool("prlimit");

        // For `llama-cli`, pass prompt via a private `0600` temp file (never in `argv`) that is
        // overwritten with zeros and removed on drop. For `CustomLocalCli`, pass via stdin.
        let prompt_file_guard = if self.config.runtime == LocalLlmRuntimeKind::LlamaCli {
            Some(PrivatePromptFile::create(&request.prompt)?)
        } else {
            None
        };

        let mut target_args: Vec<String> = Vec::new();
        match self.config.runtime {
            LocalLlmRuntimeKind::LlamaCli => {
                let prompt_file = prompt_file_guard.as_ref().ok_or_else(|| {
                    LlmBackendError::MemoryOrProcessFailed("missing temp prompt file".to_owned())
                })?;
                let ctx_size = u32::from(self.config.max_input_tokens)
                    .saturating_add(u32::from(request.max_output_tokens))
                    .saturating_add(128);
                target_args.push("-m".to_owned());
                target_args.push(model_path.to_string_lossy().into_owned());
                target_args.push("-f".to_owned());
                target_args.push(prompt_file.path().to_string_lossy().into_owned());
                target_args.push("-n".to_owned());
                target_args.push(request.max_output_tokens.to_string());
                target_args.push("-c".to_owned());
                target_args.push(ctx_size.to_string());
                target_args.push("-t".to_owned());
                target_args.push(request.max_threads.to_string());
                target_args.push("--temp".to_owned());
                target_args.push("0.1".to_owned());
                target_args.push("--no-display-prompt".to_owned());
                target_args.push("--simple-io".to_owned());
                target_args.push("--single-turn".to_owned());
            }
            LocalLlmRuntimeKind::CustomLocalCli => {
                target_args.push("--model".to_owned());
                target_args.push(model_path.to_string_lossy().into_owned());
                target_args.push("--max-tokens".to_owned());
                target_args.push(request.max_output_tokens.to_string());
                target_args.push("--threads".to_owned());
                target_args.push(request.max_threads.to_string());
            }
        }

        let mut cmd = build_isolated_command(
            unshare_bin.as_deref(),
            prlimit_bin.as_deref(),
            bin_path,
            &target_args,
            request.max_memory_mib,
            request.timeout_ms,
        );

        // Strictly scrub environment so zero proxy settings, API keys, or host secrets leak.
        cmd.env_clear();
        cmd.env("PATH", "/usr/bin:/bin");
        cmd.env("LC_ALL", "C");
        cmd.env("LANG", "C");
        cmd.env("NO_COLOR", "1");
        cmd.env("HF_HUB_OFFLINE", "1");
        cmd.env("TRANSFORMERS_OFFLINE", "1");
        cmd.env("OLLAMA_HOST", "disabled");
        cmd.env("http_proxy", "");
        cmd.env("https_proxy", "");
        cmd.env("all_proxy", "");
        cmd.env("HTTP_PROXY", "");
        cmd.env("HTTPS_PROXY", "");
        cmd.env("ALL_PROXY", "");
        cmd.env("CYROWALL_LLM_OFFLINE", "1");

        cmd.stdin(
            if self.config.runtime == LocalLlmRuntimeKind::CustomLocalCli {
                Stdio::piped()
            } else {
                Stdio::null()
            },
        );
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let started = Instant::now();
        let mut child = cmd.spawn().map_err(|e| {
            LlmBackendError::RuntimeUnavailable(format!("failed to spawn local LLM process: {e}"))
        })?;

        if self.config.runtime == LocalLlmRuntimeKind::CustomLocalCli
            && let Some(mut stdin) = child.stdin.take()
        {
            let _ = stdin.write_all(request.prompt.as_bytes());
            let _ = stdin.flush();
            // Drop stdin immediately so child sees EOF.
        }

        // Drain stdout and stderr concurrently with strict byte caps so pipe buffers can never
        // deadlock a verbose child process before `try_wait()` completes.
        let stdout_handle = child.stdout.take().map(|mut stdout| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut truncated = false;
                let mut chunk = [0u8; 2048];
                while let Ok(n) = stdout.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    let remaining = MAX_RAW_LLM_STDOUT_BYTES.saturating_sub(buf.len());
                    if remaining > 0 {
                        let take_n = n.min(remaining);
                        buf.extend_from_slice(&chunk[..take_n]);
                        if n > remaining {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                (buf, truncated)
            })
        });

        let stderr_handle = child.stderr.take().map(|stderr| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut limited = stderr.take(MAX_RAW_LLM_STDERR_BYTES as u64);
                let _ = limited.read_to_end(&mut buf);
                buf
            })
        });

        let deadline = Duration::from_millis(request.timeout_ms);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if started.elapsed() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(LlmBackendError::Timeout {
                            timeout_ms: request.timeout_ms,
                        });
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(LlmBackendError::MemoryOrProcessFailed(format!(
                        "failed polling local LLM child: {e}"
                    )));
                }
            }
        };

        let latency_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;

        let (stdout_buf, _stdout_truncated) = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_else(|| (Vec::new(), false));
        let stderr_buf = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        if !status.success() {
            let stderr_preview = String::from_utf8_lossy(&stderr_buf);
            return Err(LlmBackendError::MemoryOrProcessFailed(format!(
                "local LLM exited with status {:?}: {}",
                status.code(),
                stderr_preview.trim()
            )));
        }

        let raw_text = String::from_utf8(stdout_buf).map_err(|_| {
            LlmBackendError::MalformedOutput("local LLM emitted non-UTF-8 output".to_owned())
        })?;

        if raw_text.trim().is_empty() {
            return Err(LlmBackendError::MalformedOutput(
                "local LLM emitted empty output".to_owned(),
            ));
        }

        let runtime_label = match self.config.runtime {
            LocalLlmRuntimeKind::LlamaCli => "llama_cli_offline".to_owned(),
            LocalLlmRuntimeKind::CustomLocalCli => "custom_local_cli_offline".to_owned(),
        };

        Ok(LlmRawResponse {
            runtime_label,
            raw_text,
            latency_ms,
        })
    }
}

fn build_isolated_command(
    unshare_bin: Option<&Path>,
    prlimit_bin: Option<&Path>,
    target_bin: &Path,
    target_args: &[String],
    max_memory_mib: u32,
    timeout_ms: u64,
) -> Command {
    let cpu_secs = timeout_ms.div_ceil(1_000).clamp(2, 30);
    let as_bytes = u64::from(max_memory_mib).saturating_mul(1024 * 1024);

    if let Some(unshare) = unshare_bin {
        let mut cmd = Command::new(unshare);
        cmd.arg("-r").arg("-n").arg("--");
        if let Some(prlimit) = prlimit_bin {
            cmd.arg(prlimit)
                .arg(format!("--as={as_bytes}"))
                .arg(format!("--cpu={cpu_secs}"))
                .arg("--nofile=64")
                .arg("--");
        }
        cmd.arg(target_bin).args(target_args);
        cmd
    } else if let Some(prlimit) = prlimit_bin {
        let mut cmd = Command::new(prlimit);
        cmd.arg(format!("--as={as_bytes}"))
            .arg(format!("--cpu={cpu_secs}"))
            .arg("--nofile=64")
            .arg("--")
            .arg(target_bin)
            .args(target_args);
        cmd
    } else {
        let mut cmd = Command::new(target_bin);
        cmd.args(target_args);
        cmd
    }
}

/// Private `0600` temporary prompt file for `llama-cli -f <path>` so prompts never appear in `argv`.
/// Overwritten with zeros and unlinked on drop.
struct PrivatePromptFile {
    path: PathBuf,
    len: usize,
}

impl PrivatePromptFile {
    fn create(prompt: &str) -> Result<Self, LlmBackendError> {
        let base_dir = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = base_dir.join(format!("cyrowall-llm-prompt-{pid}-{nanos}.txt"));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| {
                LlmBackendError::MemoryOrProcessFailed(format!("create private prompt file: {e}"))
            })?;
        file.write_all(prompt.as_bytes()).map_err(|e| {
            let _ = fs::remove_file(&path);
            LlmBackendError::MemoryOrProcessFailed(format!("write private prompt file: {e}"))
        })?;
        file.flush().map_err(|e| {
            let _ = fs::remove_file(&path);
            LlmBackendError::MemoryOrProcessFailed(format!("flush private prompt file: {e}"))
        })?;
        Ok(Self {
            path,
            len: prompt.len(),
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivatePromptFile {
    fn drop(&mut self) {
        if let Ok(mut f) = OpenOptions::new().write(true).open(&self.path) {
            let zeros = vec![0u8; self.len.min(16_384)];
            let _ = f.write_all(&zeros);
            let _ = f.flush();
        }
        let _ = fs::remove_file(&self.path);
    }
}

fn find_system_tool(name: &str) -> Option<PathBuf> {
    for dir in ["/usr/bin", "/bin", "/usr/local/bin"] {
        let candidate = Path::new(dir).join(name);
        if is_safe_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn probe_unshare_netns_works(unshare_bin: &Path) -> bool {
    Command::new(unshare_bin)
        .args(["-r", "-n", "--", "/usr/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn is_safe_regular_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    meta.size() > 0 && File::open(path).is_ok()
}

fn is_safe_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    (meta.permissions().mode() & 0o111) != 0
}
