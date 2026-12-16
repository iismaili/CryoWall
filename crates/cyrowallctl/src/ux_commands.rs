//! Phase 10 CLI UX, local IPC, policy management, false-positive/allowlist workflow,
//! and PII-free redacted `export-report` command implementations (`ADR-003`, `Faz 10`).

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use cyrowall_core::{
    AllowlistEntry, CyroWallError, ExportEnvironmentSummary, IncidentJournal, IncidentJournalEvent,
    Locale, ManualReviewDecision, OperationMode, ProcessControlOps, ProtectedRootConfig,
    ResumeExecutionRequest, build_redacted_export_report, evaluate_stop_ownership,
    execute_verified_resume, format_daemon_offline_guidance, format_status_summary,
    parse_and_migrate_config, record_manual_review_in_journal, suggest_allowlist_for_incident,
};
use cyrowall_events::{
    IpcRequest, IpcResponse, OperationModeWire, POLKIT_ACTION_CHANGE_MODE,
    POLKIT_ACTION_MANAGE_ALLOWLIST, POLKIT_ACTION_MANAGE_SCOPE, POLKIT_ACTION_VIEW_SENSITIVE,
    sanitize_untrusted_text,
};
use cyrowall_platform::{
    LinuxProcessControlOps, LocalIpcClient, current_effective_uid, probe_platform_capabilities,
};

fn now_wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

pub fn resolve_locale(lang: Option<&str>) -> Locale {
    lang.map(Locale::parse_tag).unwrap_or_else(Locale::from_env)
}

pub fn make_ipc_client(socket: PathBuf, allow_unprivileged_sandbox: bool) -> LocalIpcClient {
    let expected_owner = if allow_unprivileged_sandbox && !socket.starts_with("/run/cyrowall") {
        Some(current_effective_uid())
    } else {
        Some(0)
    };
    LocalIpcClient::new(socket, expected_owner)
}

fn persist_config_atomic(
    config_path: &Path,
    cfg: &cyrowall_core::CyroWallConfig,
) -> Result<(), CyroWallError> {
    cfg.validate()?;
    let serialized = toml::to_string_pretty(cfg)
        .map_err(|e| CyroWallError::ConfigParse(format!("failed to serialize TOML config: {e}")))?;
    let tmp = config_path.with_extension("toml.tmp");
    fs::write(&tmp, serialized)?;
    fs::rename(&tmp, config_path)?;
    Ok(())
}

/// `cyrowallctl status` — live protection mode, protected scopes, unresolved/suspended counts,
/// and offline emergency recovery instructions.
pub fn run_status(
    socket: PathBuf,
    lang: Option<String>,
    json_out: bool,
    allow_unprivileged_sandbox: bool,
) -> Result<(), CyroWallError> {
    let locale = resolve_locale(lang.as_deref());
    let client = make_ipc_client(socket.clone(), allow_unprivileged_sandbox);
    match client.send_request(1, IpcRequest::GetStatus) {
        Ok(resp @ IpcResponse::Status { .. }) => {
            if json_out {
                let json = serde_json::to_string_pretty(&resp)
                    .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
                println!("{json}");
            } else {
                println!("{}", format_status_summary(&resp, locale)?);
            }
            Ok(())
        }
        Ok(IpcResponse::Error { code, message }) => Err(CyroWallError::PlatformPermissionDenied(
            format!("daemon returned {code}: {message}"),
        )),
        Ok(other) => Err(CyroWallError::ConfigParse(format!(
            "unexpected IPC response for status: {other:?}"
        ))),
        Err(err) => {
            eprintln!("{}", format_daemon_offline_guidance(locale, &socket));
            Err(err)
        }
    }
}

/// `cyrowallctl protect` — explicitly adds a user-selected directory to monitoring scope.
#[allow(clippy::too_many_arguments)]
pub fn run_protect(
    path: PathBuf,
    label: String,
    socket: Option<PathBuf>,
    config: Option<PathBuf>,
    journal: Option<PathBuf>,
    confirm: bool,
    lang: Option<String>,
    allow_unprivileged_sandbox: bool,
    enforce_gate: impl Fn(&Path, bool, u32, &str) -> Result<(), CyroWallError>,
) -> Result<(), CyroWallError> {
    let locale = resolve_locale(lang.as_deref());
    let path_str = path.to_string_lossy().to_string();
    if !confirm {
        let msg = match locale {
            Locale::Tr => format!(
                "Koruma alanı ekleme onayı gerekiyor: label='{label}', dizin='{path_str}'. CyroWall kapsamı kendiliğinden genişletmez; onaylamak için `--confirm` ekleyin."
            ),
            Locale::En => format!(
                "Explicit confirmation required to add protected root label='{label}', path='{path_str}'. Re-run with `--confirm`."
            ),
        };
        return Err(CyroWallError::ConfigSafetyViolation(msg));
    }

    if let Some(sock) = socket {
        let client = make_ipc_client(sock, allow_unprivileged_sandbox);
        match client.send_request(
            2,
            IpcRequest::ProtectRoot {
                label,
                path: path_str,
                user_confirmed: true,
            },
        )? {
            IpcResponse::Ack { message } => {
                println!("{message}");
                return Ok(());
            }
            IpcResponse::Error { code, message } => {
                return Err(CyroWallError::PlatformPermissionDenied(format!(
                    "{code}: {message}"
                )));
            }
            other => {
                return Err(CyroWallError::ConfigParse(format!(
                    "unexpected IPC response: {other:?}"
                )));
            }
        }
    }

    let cfg_path = config.ok_or_else(|| {
        CyroWallError::ConfigSafetyViolation(
            "provide either `--socket <path>` or `--config <path>` for `protect`".to_owned(),
        )
    })?;
    let caller_uid = current_effective_uid();
    enforce_gate(&cfg_path, allow_unprivileged_sandbox, caller_uid, "protect")?;

    let meta = fs::symlink_metadata(&path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(CyroWallError::ConfigSafetyViolation(
            "protected root must be a real non-symlink directory".to_owned(),
        ));
    }
    if caller_uid != 0 && meta.uid() != caller_uid {
        return Err(CyroWallError::PlatformPermissionDenied(
            "multi-user consent boundary: cannot protect another user's directory".to_owned(),
        ));
    }

    let raw = fs::read_to_string(&cfg_path)?;
    let (mut cfg, _) = parse_and_migrate_config(&raw)?;
    if cfg
        .protected_roots
        .iter()
        .any(|r| r.label == label || r.path == path)
    {
        return Err(CyroWallError::ConfigSafetyViolation(format!(
            "protected root '{label}' or path already configured"
        )));
    }
    cfg.protected_roots.push(ProtectedRootConfig {
        label: label.clone(),
        path,
        owner_uid: meta.uid(),
        canary_subdir: None,
    });
    persist_config_atomic(&cfg_path, &cfg)?;

    if let Some(journal_path) = journal
        && let Ok(mut store) = IncidentJournal::open_file(journal_path, 50 * 1024 * 1024)
    {
        let wall_ms = now_wall_ms();
        let _ = store.append(
            format!("sys-protect-{wall_ms}"),
            wall_ms,
            0,
            IncidentJournalEvent::PolicyChangeAudit {
                actor_uid: caller_uid,
                action: "protect_root".to_owned(),
                polkit_action_id: POLKIT_ACTION_MANAGE_SCOPE.to_owned(),
                authorized: true,
                summary: format!("added protected root label='{label}'"),
            },
        );
    }

    println!(
        "Protected root '{label}' added (total roots={}).",
        cfg.protected_roots.len()
    );
    Ok(())
}

/// `cyrowallctl unprotect` — explicitly removes a protected root label from monitoring scope.
#[allow(clippy::too_many_arguments)]
pub fn run_unprotect(
    label: String,
    socket: Option<PathBuf>,
    config: Option<PathBuf>,
    journal: Option<PathBuf>,
    confirm: bool,
    lang: Option<String>,
    allow_unprivileged_sandbox: bool,
    enforce_gate: impl Fn(&Path, bool, u32, &str) -> Result<(), CyroWallError>,
) -> Result<(), CyroWallError> {
    let locale = resolve_locale(lang.as_deref());
    if !confirm {
        let msg = match locale {
            Locale::Tr => format!(
                "Koruma alanı kaldırma onayı gerekiyor: label='{label}'. Onaylamak için `--confirm` ekleyin."
            ),
            Locale::En => format!(
                "Explicit confirmation required to unprotect root label='{label}'. Re-run with `--confirm`."
            ),
        };
        return Err(CyroWallError::ConfigSafetyViolation(msg));
    }

    if let Some(sock) = socket {
        let client = make_ipc_client(sock, allow_unprivileged_sandbox);
        match client.send_request(
            3,
            IpcRequest::UnprotectRoot {
                label,
                user_confirmed: true,
            },
        )? {
            IpcResponse::Ack { message } => {
                println!("{message}");
                return Ok(());
            }
            IpcResponse::Error { code, message } => {
                return Err(CyroWallError::PlatformPermissionDenied(format!(
                    "{code}: {message}"
                )));
            }
            other => {
                return Err(CyroWallError::ConfigParse(format!(
                    "unexpected IPC response: {other:?}"
                )));
            }
        }
    }

    let cfg_path = config.ok_or_else(|| {
        CyroWallError::ConfigSafetyViolation(
            "provide either `--socket <path>` or `--config <path>` for `unprotect`".to_owned(),
        )
    })?;
    let caller_uid = current_effective_uid();
    enforce_gate(
        &cfg_path,
        allow_unprivileged_sandbox,
        caller_uid,
        "unprotect",
    )?;

    let raw = fs::read_to_string(&cfg_path)?;
    let (mut cfg, _) = parse_and_migrate_config(&raw)?;
    let pos = cfg
        .protected_roots
        .iter()
        .position(|r| r.label == label)
        .ok_or_else(|| {
            CyroWallError::ConfigSafetyViolation(format!("protected root '{label}' not found"))
        })?;
    if caller_uid != 0 && cfg.protected_roots[pos].owner_uid != caller_uid {
        return Err(CyroWallError::PlatformPermissionDenied(
            "cannot remove another user's protected root".to_owned(),
        ));
    }
    cfg.protected_roots.remove(pos);
    if cfg.protected_roots.is_empty() && cfg.mode == OperationMode::Suspend {
        cfg.mode = OperationMode::AlertOnly;
    }
    persist_config_atomic(&cfg_path, &cfg)?;

    if let Some(journal_path) = journal
        && let Ok(mut store) = IncidentJournal::open_file(journal_path, 50 * 1024 * 1024)
    {
        let wall_ms = now_wall_ms();
        let _ = store.append(
            format!("sys-unprotect-{wall_ms}"),
            wall_ms,
            0,
            IncidentJournalEvent::PolicyChangeAudit {
                actor_uid: caller_uid,
                action: "unprotect_root".to_owned(),
                polkit_action_id: POLKIT_ACTION_MANAGE_SCOPE.to_owned(),
                authorized: true,
                summary: format!("removed protected root label='{label}'"),
            },
        );
    }

    println!(
        "Protected root '{label}' removed (remaining roots={}).",
        cfg.protected_roots.len()
    );
    Ok(())
}

/// `cyrowallctl mode` — changes protection mode with explicit confirmation and SUSPEND risk disclosure.
#[allow(clippy::too_many_arguments)]
pub fn run_mode_change(
    target_mode: OperationMode,
    socket: Option<PathBuf>,
    config: Option<PathBuf>,
    journal: Option<PathBuf>,
    confirm: bool,
    confirm_suspend_risk: bool,
    lang: Option<String>,
    allow_unprivileged_sandbox: bool,
    enforce_gate: impl Fn(&Path, bool, u32, &str) -> Result<(), CyroWallError>,
) -> Result<(), CyroWallError> {
    let locale = resolve_locale(lang.as_deref());
    if !confirm {
        let msg = match locale {
            Locale::Tr => {
                format!("Mod değişikliği ({target_mode:?}) için açık onay gerekiyor (`--confirm`).")
            }
            Locale::En => format!(
                "Explicit confirmation (`--confirm`) required to change mode to {target_mode:?}."
            ),
        };
        return Err(CyroWallError::ConfigSafetyViolation(msg));
    }
    if target_mode == OperationMode::Suspend && !confirm_suspend_risk {
        let msg = match locale {
            Locale::Tr => "SUSPEND modu yüksek güven eşiğinde süreçleri geri alınabilir biçimde askıya alır (yanlış pozitif riski vardır). Kurtarma: `cyrowallctl resume <id> --confirm` veya `sudo cyrowallctl emergency-resume <id> --confirm`. Etkinleştirmek için `--confirm-suspend-risk` ekleyin.".to_owned(),
            Locale::En => "SUSPEND mode may reversibly suspend high-confidence suspicious processes (false positives possible). Recovery: `cyrowallctl resume <id> --confirm` or `sudo cyrowallctl emergency-resume <id> --confirm`. Re-run with `--confirm-suspend-risk`.".to_owned(),
        };
        return Err(CyroWallError::ConfigSafetyViolation(msg));
    }

    let wire_mode = match target_mode {
        OperationMode::Off => OperationModeWire::Off,
        OperationMode::Observe => OperationModeWire::Observe,
        OperationMode::AlertOnly => OperationModeWire::AlertOnly,
        OperationMode::Suspend => OperationModeWire::Suspend,
    };

    if let Some(sock) = socket {
        let client = make_ipc_client(sock, allow_unprivileged_sandbox);
        match client.send_request(
            4,
            IpcRequest::RequestModeChange {
                target_mode: wire_mode,
                user_confirmed: true,
                suspend_risk_acknowledged: confirm_suspend_risk,
            },
        )? {
            IpcResponse::Ack { message } => {
                println!("{message}");
                return Ok(());
            }
            IpcResponse::Error { code, message } => {
                return Err(CyroWallError::PlatformPermissionDenied(format!(
                    "{code}: {message}"
                )));
            }
            other => {
                return Err(CyroWallError::ConfigParse(format!(
                    "unexpected IPC response: {other:?}"
                )));
            }
        }
    }

    let cfg_path = config.ok_or_else(|| {
        CyroWallError::ConfigSafetyViolation(
            "provide either `--socket <path>` or `--config <path>` for `mode`".to_owned(),
        )
    })?;
    let caller_uid = current_effective_uid();
    enforce_gate(&cfg_path, allow_unprivileged_sandbox, caller_uid, "mode")?;
    let raw = fs::read_to_string(&cfg_path)?;
    let (mut cfg, _) = parse_and_migrate_config(&raw)?;
    let prev = cfg.mode;
    cfg.mode = target_mode;
    if target_mode == OperationMode::Suspend {
        cfg.response.suspend_opt_in_confirmed = true;
    }
    persist_config_atomic(&cfg_path, &cfg)?;

    if let Some(journal_path) = journal
        && let Ok(mut store) = IncidentJournal::open_file(journal_path, 50 * 1024 * 1024)
    {
        let wall_ms = now_wall_ms();
        let _ = store.append(
            format!("sys-mode-{wall_ms}"),
            wall_ms,
            0,
            IncidentJournalEvent::PolicyChangeAudit {
                actor_uid: caller_uid,
                action: "change_mode".to_owned(),
                polkit_action_id: POLKIT_ACTION_CHANGE_MODE.to_owned(),
                authorized: true,
                summary: format!("mode changed {prev:?} -> {target_mode:?}"),
            },
        );
    }

    println!("Mode changed: {prev:?} -> {target_mode:?}");
    Ok(())
}

/// `cyrowallctl events` — fetches recent redacted incidents/events via IPC or verified journal.
pub fn run_events(
    socket: Option<PathBuf>,
    journal: Option<PathBuf>,
    limit: u8,
    open_only: bool,
    json_out: bool,
    lang: Option<String>,
    allow_unprivileged_sandbox: bool,
) -> Result<(), CyroWallError> {
    let locale = resolve_locale(lang.as_deref());
    if let Some(sock) = socket {
        let client = make_ipc_client(sock.clone(), allow_unprivileged_sandbox);
        match client.send_request(
            5,
            IpcRequest::ListRedactedIncidents {
                limit: limit.min(16),
                open_only,
            },
        ) {
            Ok(ref resp @ IpcResponse::RedactedIncidents { ref items }) => {
                if json_out {
                    let json = serde_json::to_string_pretty(&resp)
                        .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
                    println!("{json}");
                } else if items.is_empty() {
                    println!(
                        "{}",
                        match locale {
                            Locale::Tr => "Kayıtlı olay bulunamadı.",
                            Locale::En => "No recorded incidents found.",
                        }
                    );
                } else {
                    for item in items {
                        println!(
                            "[{}] action={} process={} confidence={:?} scope={} files={} open_suspended={}",
                            item.incident_id,
                            item.action,
                            item.process_comm_sanitized,
                            item.confidence,
                            item.protected_root_label,
                            item.affected_file_count,
                            item.is_open_suspended
                        );
                    }
                }
                return Ok(());
            }
            Ok(IpcResponse::Error { code, message }) => {
                return Err(CyroWallError::PlatformPermissionDenied(format!(
                    "{code}: {message}"
                )));
            }
            Ok(other) => {
                return Err(CyroWallError::ConfigParse(format!(
                    "unexpected IPC response: {other:?}"
                )));
            }
            Err(err) => {
                eprintln!("{}", format_daemon_offline_guidance(locale, &sock));
                return Err(err);
            }
        }
    }

    let journal_path = journal.unwrap_or_else(|| {
        Path::new(cyrowall_core::DEFAULT_INCIDENT_DIR).join(cyrowall_core::JOURNAL_FILENAME)
    });
    let state = IncidentJournal::load_readonly(&journal_path)?;
    let items: Vec<_> = state
        .incidents
        .values()
        .rev()
        .filter(|inc| !open_only || inc.status.is_open_suspended())
        .take(usize::from(limit))
        .map(cyrowall_core::ReconstructedIncident::to_redacted_view)
        .collect();
    if json_out {
        let json = serde_json::to_string_pretty(&items)
            .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
        println!("{json}");
    } else if items.is_empty() {
        println!(
            "{}",
            match locale {
                Locale::Tr => "Kayıtlı olay bulunamadı.",
                Locale::En => "No recorded incidents found.",
            }
        );
    } else {
        for item in items {
            println!(
                "[{}] action={} process={} risk={:?} confidence={:?} scope={} files={} open_suspended={}",
                item.incident_id,
                item.cyrowall_action,
                item.process_comm_sanitized,
                item.risk_level,
                item.confidence,
                item.protected_root_label,
                item.affected_file_count,
                item.is_open_suspended
            );
        }
    }
    Ok(())
}

/// Top-level `cyrowallctl resume <incident-id>` with visible process identity/summary preview
/// and explicit confirmation before sending `SIGCONT`.
#[allow(clippy::too_many_arguments)]
pub fn run_top_level_resume(
    incident_id: String,
    socket: Option<PathBuf>,
    journal: Option<PathBuf>,
    confirm: bool,
    confirm_ambiguous: bool,
    lang: Option<String>,
    allow_unprivileged_sandbox: bool,
    enforce_gate: impl Fn(&Path, bool, u32, &str) -> Result<(), CyroWallError>,
) -> Result<(), CyroWallError> {
    let locale = resolve_locale(lang.as_deref());
    if let Some(sock) = socket {
        let client = make_ipc_client(sock, allow_unprivileged_sandbox);
        if let Ok(IpcResponse::RedactedIncidentDetail { detail }) = client.send_request(
            6,
            IpcRequest::GetRedactedIncident {
                incident_id: incident_id.clone(),
            },
        ) {
            eprintln!(
                "{}",
                match locale {
                    Locale::Tr => format!(
                        "Süreç özeti: id={} süreç={} uygulama={:?} sahiplik={} risk={} güven={:?}",
                        detail.summary.incident_id,
                        detail.summary.process_comm_sanitized,
                        detail.exe_basename,
                        detail.stop_ownership,
                        detail.risk_level,
                        detail.summary.confidence
                    ),
                    Locale::En => format!(
                        "Process summary: id={} process={} app={:?} ownership={} risk={} confidence={:?}",
                        detail.summary.incident_id,
                        detail.summary.process_comm_sanitized,
                        detail.exe_basename,
                        detail.stop_ownership,
                        detail.risk_level,
                        detail.summary.confidence
                    ),
                }
            );
        }
        if !confirm {
            return Err(CyroWallError::ConfigSafetyViolation(match locale {
                Locale::Tr => format!(
                    "Otomatik devam ettirme kapalıdır (SR-REC-03). Yukarıdaki süreç kimliğini doğruladıktan sonra `cyrowallctl resume {incident_id} --confirm` çalıştırın."
                ),
                Locale::En => format!(
                    "Auto-resume is disabled (SR-REC-03). After verifying the process identity above, run `cyrowallctl resume {incident_id} --confirm`."
                ),
            }));
        }
        match client.send_request(
            7,
            IpcRequest::RequestResume {
                incident_id,
                user_confirmed: confirm,
                confirm_ambiguous,
            },
        )? {
            IpcResponse::Ack { message } => {
                println!("{message}");
                return Ok(());
            }
            IpcResponse::Error { code, message } => {
                return Err(CyroWallError::PlatformPermissionDenied(format!(
                    "{code}: {message}"
                )));
            }
            other => {
                return Err(CyroWallError::ConfigParse(format!(
                    "unexpected IPC response: {other:?}"
                )));
            }
        }
    }

    let journal_path = journal.unwrap_or_else(|| {
        Path::new(cyrowall_core::DEFAULT_INCIDENT_DIR).join(cyrowall_core::JOURNAL_FILENAME)
    });
    let ops = LinuxProcessControlOps::new();
    let caller_euid = ops.current_euid();
    enforce_gate(
        &journal_path,
        allow_unprivileged_sandbox,
        caller_euid,
        "resume",
    )?;
    let mut store = IncidentJournal::open_file(journal_path, 50 * 1024 * 1024)?;
    let state = store.load_verified()?;
    if let Some(inc) = state.incidents.get(&incident_id) {
        let view = inc.to_redacted_view();
        let own = evaluate_stop_ownership(&state, &incident_id, &ops);
        eprintln!(
            "Process identity summary: id={} process={} app={:?} ownership={:?} confidence={:?}",
            view.incident_id,
            view.process_comm_sanitized,
            view.exe_basename,
            own.ownership,
            view.confidence
        );
    }
    let res = execute_verified_resume(
        &mut store,
        &incident_id,
        &ops,
        ResumeExecutionRequest {
            actor_uid: caller_euid,
            via_emergency_cli: false,
            user_confirmed: confirm,
            confirm_ambiguous,
            wall_time_ms: now_wall_ms(),
            monotonic_ns: 0,
        },
    )?;
    let json = serde_json::to_string_pretty(&res)
        .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
    println!("{json}");
    Ok(())
}

/// Records an audited `SensitiveAccessAudit` event when `--sensitive` / `--root-details` is used.
pub fn audit_sensitive_access(
    journal_path: &Path,
    incident_id: &str,
    actor_uid: u32,
    authorized: bool,
    reason: &str,
) {
    if let Ok(mut store) = IncidentJournal::open_file(journal_path.to_path_buf(), 50 * 1024 * 1024)
    {
        let wall_ms = now_wall_ms();
        let _ = store.append(
            incident_id.to_owned(),
            wall_ms,
            0,
            IncidentJournalEvent::SensitiveAccessAudit {
                actor_uid,
                polkit_action_id: POLKIT_ACTION_VIEW_SENSITIVE.to_owned(),
                authorized,
                reason: sanitize_untrusted_text(reason, 160),
            },
        );
    }
}

/// `cyrowallctl false-positive <incident-id>` — audited false-positive report + allowlist suggestion.
#[allow(clippy::too_many_arguments)]
pub fn run_false_positive(
    incident_id: String,
    socket: Option<PathBuf>,
    journal: Option<PathBuf>,
    note: String,
    propose_allowlist: bool,
    allow_unprivileged_sandbox: bool,
    enforce_gate: impl Fn(&Path, bool, u32, &str) -> Result<(), CyroWallError>,
) -> Result<(), CyroWallError> {
    if let Some(sock) = socket {
        let client = make_ipc_client(sock, allow_unprivileged_sandbox);
        match client.send_request(8, IpcRequest::ReportFalsePositive { incident_id, note })? {
            IpcResponse::Ack { message } => {
                println!("{message}");
                return Ok(());
            }
            IpcResponse::Error { code, message } => {
                return Err(CyroWallError::PlatformPermissionDenied(format!(
                    "{code}: {message}"
                )));
            }
            other => {
                return Err(CyroWallError::ConfigParse(format!(
                    "unexpected IPC response: {other:?}"
                )));
            }
        }
    }

    let journal_path = journal.unwrap_or_else(|| {
        Path::new(cyrowall_core::DEFAULT_INCIDENT_DIR).join(cyrowall_core::JOURNAL_FILENAME)
    });
    let caller_euid = current_effective_uid();
    enforce_gate(
        &journal_path,
        allow_unprivileged_sandbox,
        caller_euid,
        "false-positive",
    )?;
    let mut store = IncidentJournal::open_file(journal_path, 50 * 1024 * 1024)?;
    let state = store.load_verified()?;
    let inc = state.incidents.get(&incident_id).ok_or_else(|| {
        CyroWallError::ProcessIdentityUnverified(format!(
            "incident '{incident_id}' not found in verified journal"
        ))
    })?;
    let suggestion = if propose_allowlist {
        Some(suggest_allowlist_for_incident(inc))
    } else {
        None
    };

    record_manual_review_in_journal(
        &mut store,
        &incident_id,
        caller_euid,
        ManualReviewDecision::ConfirmedFalsePositive,
        &note,
        now_wall_ms(),
        0,
    )?;

    let out = serde_json::json!({
        "incident_id": incident_id,
        "decision": "confirmed_false_positive",
        "actor_uid": caller_euid,
        "allowlist_suggestion": suggestion,
    });
    let json = serde_json::to_string_pretty(&out)
        .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
    println!("{json}");
    Ok(())
}

/// `cyrowallctl allowlist` — list, propose (from verified incident), add, or remove verified entries.
pub fn run_allowlist_list(config: PathBuf) -> Result<(), CyroWallError> {
    let raw = fs::read_to_string(&config)?;
    let (cfg, _) = parse_and_migrate_config(&raw)?;
    let entries: Vec<_> = cfg
        .response
        .allowlist
        .iter()
        .map(|a| {
            serde_json::json!({
                "label": a.label,
                "exe_basename": a.exe_path.file_name().and_then(|s| s.to_str()),
                "has_sha256_pin": a.exe_sha256.is_some(),
            })
        })
        .collect();
    let json = serde_json::to_string_pretty(&entries)
        .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
    println!("{json}");
    Ok(())
}

pub fn run_allowlist_propose(
    incident_id: String,
    journal: Option<PathBuf>,
) -> Result<(), CyroWallError> {
    let journal_path = journal.unwrap_or_else(|| {
        Path::new(cyrowall_core::DEFAULT_INCIDENT_DIR).join(cyrowall_core::JOURNAL_FILENAME)
    });
    let state = IncidentJournal::load_readonly(&journal_path)?;
    let inc = state.incidents.get(&incident_id).ok_or_else(|| {
        CyroWallError::ProcessIdentityUnverified(format!(
            "incident '{incident_id}' not found in verified journal"
        ))
    })?;
    let suggestion = suggest_allowlist_for_incident(inc);
    let json = serde_json::to_string_pretty(&suggestion)
        .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
    println!("{json}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn run_allowlist_add(
    config: PathBuf,
    label: String,
    exe: PathBuf,
    sha256: Option<String>,
    confirm: bool,
    journal: Option<PathBuf>,
    allow_unprivileged_sandbox: bool,
    enforce_gate: impl Fn(&Path, bool, u32, &str) -> Result<(), CyroWallError>,
) -> Result<(), CyroWallError> {
    if !confirm {
        return Err(CyroWallError::ConfigSafetyViolation(
            "adding an allowlist entry requires explicit `--confirm`".to_owned(),
        ));
    }
    let caller_uid = current_effective_uid();
    enforce_gate(
        &config,
        allow_unprivileged_sandbox,
        caller_uid,
        "allowlist add",
    )?;
    let raw = fs::read_to_string(&config)?;
    let (mut cfg, _) = parse_and_migrate_config(&raw)?;
    if cfg.response.allowlist.iter().any(|a| a.label == label) {
        return Err(CyroWallError::ConfigSafetyViolation(format!(
            "allowlist label '{label}' already exists"
        )));
    }
    cfg.response.allowlist.push(AllowlistEntry {
        label: label.clone(),
        exe_path: exe,
        exe_sha256: sha256,
    });
    persist_config_atomic(&config, &cfg)?;

    if let Some(journal_path) = journal
        && let Ok(mut store) = IncidentJournal::open_file(journal_path, 50 * 1024 * 1024)
    {
        let wall_ms = now_wall_ms();
        let _ = store.append(
            format!("sys-allowlist-add-{wall_ms}"),
            wall_ms,
            0,
            IncidentJournalEvent::PolicyChangeAudit {
                actor_uid: caller_uid,
                action: "allowlist_add".to_owned(),
                polkit_action_id: POLKIT_ACTION_MANAGE_ALLOWLIST.to_owned(),
                authorized: true,
                summary: format!("added verified allowlist entry label='{label}'"),
            },
        );
    }
    println!("Allowlist entry '{label}' added.");
    Ok(())
}

pub fn run_allowlist_remove(
    config: PathBuf,
    label: String,
    confirm: bool,
    journal: Option<PathBuf>,
    allow_unprivileged_sandbox: bool,
    enforce_gate: impl Fn(&Path, bool, u32, &str) -> Result<(), CyroWallError>,
) -> Result<(), CyroWallError> {
    if !confirm {
        return Err(CyroWallError::ConfigSafetyViolation(
            "removing an allowlist entry requires explicit `--confirm`".to_owned(),
        ));
    }
    let caller_uid = current_effective_uid();
    enforce_gate(
        &config,
        allow_unprivileged_sandbox,
        caller_uid,
        "allowlist remove",
    )?;
    let raw = fs::read_to_string(&config)?;
    let (mut cfg, _) = parse_and_migrate_config(&raw)?;
    let before = cfg.response.allowlist.len();
    cfg.response.allowlist.retain(|a| a.label != label);
    if cfg.response.allowlist.len() == before {
        return Err(CyroWallError::ConfigSafetyViolation(format!(
            "allowlist label '{label}' not found"
        )));
    }
    persist_config_atomic(&config, &cfg)?;

    if let Some(journal_path) = journal
        && let Ok(mut store) = IncidentJournal::open_file(journal_path, 50 * 1024 * 1024)
    {
        let wall_ms = now_wall_ms();
        let _ = store.append(
            format!("sys-allowlist-rm-{wall_ms}"),
            wall_ms,
            0,
            IncidentJournalEvent::PolicyChangeAudit {
                actor_uid: caller_uid,
                action: "allowlist_remove".to_owned(),
                polkit_action_id: POLKIT_ACTION_MANAGE_ALLOWLIST.to_owned(),
                authorized: true,
                summary: format!("removed allowlist entry label='{label}'"),
            },
        );
    }
    println!("Allowlist entry '{label}' removed.");
    Ok(())
}

/// `cyrowallctl export-report` — generates a PII-free, redacted bug/incident report aligned
/// with the Phase 14 template (`DH-01..05`).
pub fn run_export_report(
    config: Option<PathBuf>,
    journal: Option<PathBuf>,
    incident_id: Option<String>,
    kind: String,
    note: String,
    output: Option<PathBuf>,
) -> Result<(), CyroWallError> {
    let parsed_cfg = match config {
        Some(path) => {
            let raw = fs::read_to_string(&path)?;
            let (cfg, _) = parse_and_migrate_config(&raw)?;
            Some(cfg)
        }
        None => None,
    };

    let journal_state = match journal {
        Some(path) if path.exists() => Some(IncidentJournal::load_readonly(&path)?),
        _ => None,
    };

    let selected: Vec<&cyrowall_core::ReconstructedIncident> = match (&journal_state, &incident_id)
    {
        (Some(st), Some(id)) => {
            let inc = st.incidents.get(id).ok_or_else(|| {
                CyroWallError::ProcessIdentityUnverified(format!(
                    "incident '{id}' not found in verified journal"
                ))
            })?;
            vec![inc]
        }
        (Some(st), None) => st.incidents.values().rev().collect(),
        (None, Some(id)) => {
            return Err(CyroWallError::ProcessIdentityUnverified(format!(
                "incident '{id}' requested, but no readable `--journal` was provided"
            )));
        }
        (None, None) => Vec::new(),
    };

    let open_suspended_count = journal_state
        .as_ref()
        .map_or(0, |st| st.open_suspended_incidents().len());
    let total_records = journal_state.as_ref().map_or(0, |st| st.records.len());

    let caps = probe_platform_capabilities();
    let env = ExportEnvironmentSummary {
        os: caps.os.to_owned(),
        arch: caps.arch.to_owned(),
        lockdown_mode: caps.lockdown_mode,
        btf_vmlinux_present: caps.btf_vmlinux_present,
        pidfd_supported: caps.pidfd_supported,
        fanotify_state: format!("{:?}", caps.fanotify_state),
        ebpf_state: format!("{:?}", caps.ebpf_state),
        btrfs_state: format!("{:?}", caps.btrfs_state),
    };

    let report = build_redacted_export_report(
        env!("CARGO_PKG_VERSION"),
        now_wall_ms(),
        env,
        parsed_cfg.as_ref(),
        &selected,
        open_suspended_count,
        total_records,
        &kind,
        &note,
    )?;

    let json = serde_json::to_string_pretty(&report)
        .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;

    if let Some(out_path) = output {
        fs::write(&out_path, &json)?;
        println!(
            "Redacted report exported (PII-checked, zero full paths/file contents) -> {}",
            out_path.display()
        );
    } else {
        println!("{json}");
    }
    Ok(())
}
