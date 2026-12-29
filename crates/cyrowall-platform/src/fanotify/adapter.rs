//! Live Linux `fanotify` asynchronous notification observer (`ADR-001`, `ADR-004`, `ADR-008`).
//!
//! Strictly implements [`NotificationEventStream`] using `FAN_CLASS_NOTIF` (zero permission marks,
//! mathematically non-blocking in `OBSERVE`/`ALERT_ONLY` modes). Never reads or emits file contents.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use cyrowall_core::{
    BoundedRingQueue, CanaryLookupIndex, CyroWallError, OperationMode, QueuePushOutcome,
};
use cyrowall_events::{
    AttributionConfidence, EventEnvelope, EventKind, EventSource, FileEvent, IpcResponse,
    NamespaceIsolation, ProcessIdentity, ServiceHealth,
};

use super::failsafe::{DegradedReason, FailSafeController};
use super::parser::{
    CURATED_NOTIFY_MASK_FILESYSTEM, CURATED_NOTIFY_MASK_INODE, FAN_CREATE,
    FAN_EVENT_INFO_TYPE_FID, FAN_MOVED_TO, FAN_ONDIR, FAN_Q_OVERFLOW, decode_event_kinds,
};
use super::path_guard::{PathGuardOutcome, ProtectedScope};
use super::process_cache::{ProcessCacheStats, ProcessIdentityCache, ProcfsProcessInspector};
use super::sys::{
    AlignedEventBuffer, DirHandleKey, InstalledIgnoreMode, InstalledMarkScope, OwnedFanotifyRecord,
    add_canary_inode_mark, add_ignore_mark, add_notify_mark, capture_dir_handle, fstat_event_fd,
    init_notify_group, poll_and_read_batch, readlink_event_fd,
};
use super::{
    FanotifyAdapterConfig, FanotifyCounters, FanotifyHealthSnapshot, FanotifyObserver,
    IgnoreMarkMode, MarkScope, NotificationEventStream,
};

/// Hard cap on cached directory handle mappings to prevent unbounded memory growth (`SR-DOS-01`).
const MAX_CACHED_DIR_HANDLES: usize = 4096;

/// Short hot-path TTL (2 s) for process identity cache entries to minimize PID reuse window.
/// Note: Enforcement in Faz 07 MUST still re-verify live `pidfd` + `start_time_ticks` before signaling.
const MAX_HOT_PATH_PROC_CACHE_TTL_NS: u64 = 2_000_000_000;

/// Metadata cached per marked directory for O(1) `DFID_NAME` handle matching.
#[derive(Debug, Clone)]
struct MarkedDirMeta {
    canonical_path: PathBuf,
    device_id: u64,
}

/// Resolved in-scope event location and optional file/handle identifiers.
#[derive(Debug)]
struct ResolvedEventLocation {
    root_label: String,
    relative_path_root_only: String,
    device_id: Option<u64>,
    inode: Option<u64>,
    handle_fp: Option<u64>,
}

/// Live Linux `fanotify` asynchronous observer (`FAN_CLASS_NOTIF`, zero permission gating).
#[derive(Debug)]
pub struct LinuxFanotifyObserver {
    fan_fd: std::os::fd::OwnedFd,
    read_buf: AlignedEventBuffer,
    max_batch_events: usize,
    scope: ProtectedScope,
    dir_handles: HashMap<DirHandleKey, MarkedDirMeta>,
    /// Fallback metadata used if a filesystem does not support `name_to_handle_at` and only one root exists.
    single_root_fallback: Option<MarkedDirMeta>,
    pidfd_enabled: bool,
    dfid_name_enabled: bool,
    mark_scope: MarkScope,
    ignore_mark_mode: IgnoreMarkMode,
    ignore_marks_installed: usize,
    process_cache: ProcessIdentityCache<ProcfsProcessInspector>,
    queue: BoundedRingQueue<EventEnvelope>,
    failsafe: FailSafeController,
    counters: FanotifyCounters,
    canary_index: Option<CanaryLookupIndex>,
    next_sequence_id: u64,
    monotonic_origin: Instant,
}

impl LinuxFanotifyObserver {
    /// Creates and initializes a live Linux `fanotify` notification observer for user-selected roots.
    ///
    /// - Strictly uses `FAN_CLASS_NOTIF` — NEVER registers permission marks (`SR-FAIL-01`).
    /// - Marks ONLY validated `config.protected_roots`.
    /// - Applies ignore marks (`FAN_MARK_IGNORE_SURV` with safe fallback) for CyroWall internal paths
    ///   and explicit `config.excluded_paths`.
    pub fn new(config: FanotifyAdapterConfig) -> Result<Self, CyroWallError> {
        if config.mode == OperationMode::Off {
            return Err(CyroWallError::ConfigSafetyViolation(
                "cannot start LinuxFanotifyObserver when OperationMode::Off".to_owned(),
            ));
        }
        if config.protected_roots.is_empty() {
            return Err(CyroWallError::ConfigSafetyViolation(
                "protected_roots must be non-empty before activating fanotify observer".to_owned(),
            ));
        }

        let scope = ProtectedScope::from_configs(&config.protected_roots, &config.excluded_paths)?;
        let init = init_notify_group(config.prefer_pidfd)?;
        let mut failsafe = FailSafeController::new(config.mode);

        if config.restarted_from_previous_session {
            failsafe.record_daemon_restart();
        }
        if config.prefer_pidfd && !init.pidfd_enabled {
            failsafe.record_privilege_degradation(DegradedReason::PidfdUnavailableFallback);
        }

        let mut dir_handles = HashMap::with_capacity(scope.roots().len());
        let mut installed_scope = MarkScope::Filesystem;
        let mut any_privilege_fallback = false;

        for root in scope.roots() {
            let actual = add_notify_mark(
                &init.fd,
                &root.canonical_path,
                config.prefer_filesystem_mark,
                CURATED_NOTIFY_MASK_FILESYSTEM,
                CURATED_NOTIFY_MASK_INODE,
            )?;

            match actual {
                InstalledMarkScope::Filesystem => {}
                InstalledMarkScope::InodeDirectory => {
                    installed_scope = MarkScope::InodeDirectory;
                }
                InstalledMarkScope::InodeDirectoryPrivilegeFallback => {
                    any_privilege_fallback = true;
                    installed_scope = MarkScope::InodeDirectory;
                }
            }

            let dev_id = std::fs::metadata(&root.canonical_path)
                .map(|m| m.dev())
                .unwrap_or(0);
            let meta = MarkedDirMeta {
                canonical_path: root.canonical_path.clone(),
                device_id: dev_id,
            };
            if let Some(key) = capture_dir_handle(&root.canonical_path) {
                dir_handles.insert(key, meta);
            }

            if installed_scope == MarkScope::InodeDirectory {
                watch_existing_subdirectories(
                    &init.fd,
                    &scope,
                    &mut dir_handles,
                    &root.canonical_path,
                    &root.canonical_path,
                );
            }
        }

        if any_privilege_fallback && config.prefer_filesystem_mark {
            failsafe.record_privilege_degradation(DegradedReason::PrivilegeDegradedInodeFallback);
        }

        // Apply ignore marks for CyroWall internal dirs + explicit user exclusions (ADR-004).
        let ignore_mask = match installed_scope {
            MarkScope::Filesystem => CURATED_NOTIFY_MASK_FILESYSTEM,
            MarkScope::InodeDirectory => CURATED_NOTIFY_MASK_INODE,
        };
        let mut ignore_mode = IgnoreMarkMode::UserspaceOnly;
        let mut ignore_marks_installed = 0usize;

        for ex_path in scope
            .cyrowall_exclusions()
            .iter()
            .chain(scope.user_exclusions().iter())
        {
            match add_ignore_mark(&init.fd, ex_path, ignore_mask) {
                InstalledIgnoreMode::FanMarkIgnoreSurv => {
                    ignore_mode = IgnoreMarkMode::FanMarkIgnoreSurv;
                    ignore_marks_installed = ignore_marks_installed.saturating_add(1);
                }
                InstalledIgnoreMode::LegacyIgnoredMask => {
                    if ignore_mode != IgnoreMarkMode::FanMarkIgnoreSurv {
                        ignore_mode = IgnoreMarkMode::LegacyIgnoredMask;
                    }
                    ignore_marks_installed = ignore_marks_installed.saturating_add(1);
                }
                InstalledIgnoreMode::UserspaceOnly => {}
            }
        }

        let single_root_fallback = if installed_scope == MarkScope::InodeDirectory
            && dir_handles.is_empty()
            && scope.roots().len() == 1
        {
            let root = &scope.roots()[0];
            let dev_id = std::fs::metadata(&root.canonical_path)
                .map(|m| m.dev())
                .unwrap_or(0);
            Some(MarkedDirMeta {
                canonical_path: root.canonical_path.clone(),
                device_id: dev_id,
            })
        } else {
            None
        };

        let ttl_ns = config
            .window_secs
            .saturating_mul(1_000_000_000)
            .min(MAX_HOT_PATH_PROC_CACHE_TTL_NS);

        Ok(Self {
            fan_fd: init.fd,
            read_buf: AlignedEventBuffer::with_byte_capacity(config.read_buffer_bytes),
            max_batch_events: config.max_batch_events.clamp(1, 4096),
            scope,
            dir_handles,
            single_root_fallback,
            pidfd_enabled: init.pidfd_enabled,
            dfid_name_enabled: init.dfid_name_enabled,
            mark_scope: installed_scope,
            ignore_mark_mode: ignore_mode,
            ignore_marks_installed,
            process_cache: ProcessIdentityCache::with_procfs(config.max_tracked_processes, ttl_ns),
            queue: BoundedRingQueue::with_capacity(config.event_queue_capacity),
            failsafe,
            counters: FanotifyCounters::default(),
            canary_index: None,
            next_sequence_id: 1,
            monotonic_origin: Instant::now(),
        })
    }

    /// Registers an additional subdirectory handle under an already-protected root
    /// (useful in unprivileged `InodeDirectory` sandbox tests where marks are non-recursive).
    pub fn watch_subdirectory(
        &mut self,
        root_label: &str,
        subdir: &std::path::Path,
    ) -> Result<(), CyroWallError> {
        let canonical = std::fs::canonicalize(subdir)?;
        let belongs = self
            .scope
            .roots()
            .iter()
            .any(|r| r.label == root_label && canonical.starts_with(&r.canonical_path));
        if !belongs {
            return Err(CyroWallError::ConfigSafetyViolation(
                "subdirectory must reside inside an already-configured protected root".to_owned(),
            ));
        }
        let _ = add_notify_mark(
            &self.fan_fd,
            &canonical,
            false,
            CURATED_NOTIFY_MASK_FILESYSTEM,
            CURATED_NOTIFY_MASK_INODE,
        )?;
        let dev_id = std::fs::metadata(&canonical).map(|m| m.dev()).unwrap_or(0);
        if self.dir_handles.len() < MAX_CACHED_DIR_HANDLES
            && let Some(key) = capture_dir_handle(&canonical)
        {
            self.dir_handles.insert(
                key,
                MarkedDirMeta {
                    canonical_path: canonical,
                    device_id: dev_id,
                },
            );
        }
        Ok(())
    }

    /// Attaches a bounded O(1) [`CanaryLookupIndex`] for hot-path canary tagging and optionally
    /// installs targeted notify-only inode marks on active canary files (`ADR-005`).
    ///
    /// Returns the number of targeted canary inode marks successfully installed in the kernel.
    pub fn attach_canary_index(
        &mut self,
        index: CanaryLookupIndex,
        canary_paths: &[PathBuf],
        monitor_reads: bool,
    ) -> usize {
        self.canary_index = Some(index);
        let mut installed = 0usize;
        for path in canary_paths {
            if let Ok(true) = add_canary_inode_mark(&self.fan_fd, path, monitor_reads) {
                installed = installed.saturating_add(1);
            }
        }
        installed
    }

    /// Returns the reusable read buffer size in bytes.
    pub fn read_buffer_bytes(&self) -> usize {
        self.read_buf.byte_capacity()
    }

    /// Returns bounded process cache telemetry counters.
    pub const fn process_cache_stats(&self) -> ProcessCacheStats {
        self.process_cache.stats()
    }

    /// Projects live adapter health into a validated IPC status response (`ADR-003`).
    pub fn to_ipc_status(&self, open_suspended_count: u16, ebpf_active: bool) -> IpcResponse {
        self.to_ipc_status_with_ebpf(open_suspended_count, ebpf_active, 0, None)
    }

    /// Projects live adapter health combined with optional eBPF drop/fallback state (`SR-FAIL-04`).
    pub fn to_ipc_status_with_ebpf(
        &self,
        open_suspended_count: u16,
        ebpf_active: bool,
        ebpf_dropped_events: u64,
        ebpf_fallback_code: Option<&str>,
    ) -> IpcResponse {
        let mut status = self.failsafe.to_ipc_status(
            self.scope.roots().len().min(u16::MAX as usize) as u16,
            open_suspended_count,
            ebpf_active,
        );
        if let IpcResponse::Status {
            ref mut active_canaries_count,
            ref mut ebpf_dropped_total,
            ref mut dropped_events_total,
            ref mut health,
            ref mut degraded_reasons,
            ..
        } = status
        {
            *active_canaries_count = self
                .canary_index
                .as_ref()
                .map_or(0, |idx| idx.len().min(u16::MAX as usize) as u16);
            *ebpf_dropped_total = ebpf_dropped_events;
            *dropped_events_total = dropped_events_total.saturating_add(ebpf_dropped_events);
            if ebpf_dropped_events > 0 {
                *health = ServiceHealth::Degraded;
                let code = "CYROWALL-E4001:ebpf_ringbuf_drops".to_owned();
                if !degraded_reasons.contains(&code)
                    && degraded_reasons.len() < cyrowall_events::ipc::MAX_DEGRADED_REASONS
                {
                    degraded_reasons.push(code);
                }
            }
            if let Some(code) = ebpf_fallback_code {
                let code_owned = code.to_owned();
                if !degraded_reasons.contains(&code_owned)
                    && degraded_reasons.len() < cyrowall_events::ipc::MAX_DEGRADED_REASONS
                {
                    degraded_reasons.push(code_owned);
                }
            }
        }
        status
    }

    /// Returns a snapshot of adapter health, capabilities, and loss/exclusion counters.
    pub fn health_snapshot(&self) -> FanotifyHealthSnapshot {
        FanotifyHealthSnapshot {
            configured_mode: self.failsafe.configured_mode(),
            effective_mode: self.failsafe.effective_mode(),
            health: self.failsafe.health(),
            mark_scope: self.mark_scope,
            pidfd_enabled: self.pidfd_enabled,
            dfid_name_enabled: self.dfid_name_enabled,
            ignore_mark_mode: self.ignore_mark_mode,
            ignore_marks_installed: self.ignore_marks_installed,
            counters: self.counters,
            degraded_reasons: self
                .failsafe
                .degraded_reasons()
                .iter()
                .map(|r| r.as_code_str().to_owned())
                .collect(),
            queue_len: self.queue.len(),
            queue_capacity: self.queue.capacity(),
            process_cache_len: self.process_cache.len(),
        }
    }

    /// Acknowledges post-restart recovery checks once marks and emergency journal are verified.
    pub fn acknowledge_restart_recovery(&mut self) {
        self.failsafe.acknowledge_restart_recovery();
    }

    /// Attempts to recover from overflow cooldown if the queue has drained.
    pub fn tick_failsafe_recovery(&mut self) {
        let now_ns = self.now_monotonic_ns();
        self.failsafe
            .try_recover_overflow_cooldown(now_ns, self.queue.is_empty());
    }

    fn now_monotonic_ns(&self) -> u64 {
        self.monotonic_origin
            .elapsed()
            .as_nanos()
            .min(u128::from(u64::MAX)) as u64
    }

    fn now_wall_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0)
    }

    fn normalize_and_enqueue(&mut self, rec: OwnedFanotifyRecord) -> usize {
        let now_ns = self.now_monotonic_ns();
        let wall_ms = Self::now_wall_ms();
        self.counters.raw_records_read = self.counters.raw_records_read.saturating_add(1);

        // 1. Handle kernel FAN_Q_OVERFLOW immediately — never hide loss (ADR-004).
        if (rec.mask & FAN_Q_OVERFLOW) != 0 {
            self.counters.kernel_overflow_events =
                self.counters.kernel_overflow_events.saturating_add(1);
            self.failsafe.record_kernel_overflow(now_ns);
            tracing::warn!(
                target: "cyrowall::fanotify",
                code = "CYROWALL-E4001",
                kernel_overflows = self.counters.kernel_overflow_events,
                "fanotify_kernel_queue_overflow"
            );

            let root_label = self
                .scope
                .roots()
                .first()
                .map(|r| r.label.clone())
                .unwrap_or_else(|| "ProtectedScope".to_owned());

            let ev = FileEvent {
                monotonic_ns: now_ns,
                wall_time_ms: wall_ms,
                source: EventSource::FanotifyNotify,
                kind: EventKind::QueueOverflow,
                protected_root_label: root_label,
                device_id: None,
                inode: None,
                relative_path_root_only: None,
                process: None,
                is_canary: false,
                canary_id: None,
                dropped_before: self.failsafe.total_dropped_events(),
            };
            return self.push_normalized(ev, now_ns);
        }

        // 2. Decode only notification event kinds (`allow_perm = false` enforces SR-FAIL-01).
        let kinds = decode_event_kinds(rec.mask, false);
        if kinds.is_empty() {
            return 0;
        }

        // 3. Resolve path, device_id, and inode strictly as untrusted metadata (zero content read).
        let Some(ResolvedEventLocation {
            root_label,
            relative_path_root_only,
            device_id,
            inode,
            handle_fp,
        }) = self.resolve_event_location(&rec)
        else {
            return 0;
        };

        // In directory-scoped inode mode, automatically watch newly created/moved-in subdirectories
        // under protected roots so nested files remain covered without `FAN_MARK_FILESYSTEM`.
        if self.mark_scope == MarkScope::InodeDirectory
            && (rec.mask & FAN_ONDIR) != 0
            && (rec.mask & (FAN_CREATE | FAN_MOVED_TO)) != 0
            && self.dir_handles.len() < MAX_CACHED_DIR_HANDLES
        {
            self.try_watch_new_subdir(&root_label, &relative_path_root_only);
        }

        // O(1) canary identity tagging on hot path (`ADR-005`).
        let canary_id = self.canary_index.as_ref().and_then(|idx| {
            idx.lookup(
                &root_label,
                Some(&relative_path_root_only),
                device_id,
                inode,
                handle_fp,
            )
            .map(|hit| hit.entry.canary_id.clone())
        });
        let is_canary = canary_id.is_some();

        // 4. Resolve process identity at event time using bounded LRU cache.
        let pidfd_verified = rec.pidfd.is_some();
        let process: ProcessIdentity = if rec.pidfd_exited_or_failed && rec.pid <= 0 {
            ProcessIdentity::unknown(0, NamespaceIsolation::Unresolved)
        } else {
            let mut id = self.process_cache.resolve(rec.pid, pidfd_verified, now_ns);
            if rec.pidfd_exited_or_failed && id.confidence == AttributionConfidence::High {
                id.confidence = AttributionConfidence::Low;
            }
            id
        };

        // `rec` (including its `OwnedFd` event_fd and `OwnedFd` pidfd) is dropped immediately
        // after extracting metadata — before pushing into the bounded queue.
        drop(rec);

        let mut emitted = 0usize;
        for &kind in kinds.as_slice() {
            let ev = FileEvent {
                monotonic_ns: now_ns,
                wall_time_ms: wall_ms,
                source: EventSource::FanotifyNotify,
                kind,
                protected_root_label: root_label.clone(),
                device_id,
                inode,
                relative_path_root_only: Some(relative_path_root_only.clone()),
                process: Some(process.clone()),
                is_canary,
                canary_id: canary_id.clone(),
                dropped_before: self.failsafe.total_dropped_events(),
            };
            emitted = emitted.saturating_add(self.push_normalized(ev, now_ns));
        }
        emitted
    }

    fn resolve_event_location(
        &mut self,
        rec: &OwnedFanotifyRecord,
    ) -> Option<ResolvedEventLocation> {
        // Case A: DFID_NAME / FID record attached by kernel (`FAN_REPORT_DFID_NAME`).
        if let Some(ref fid) = rec.fid_info {
            let handle_only_fp = fid.handle_only_fingerprint();

            // A1. Direct file-level FID event (e.g. targeted canary inode mark: survives rename/move).
            if fid.info_type == FAN_EVENT_INFO_TYPE_FID
                && let Some(ref idx) = self.canary_index
                && let Some(hit) = idx.lookup("", None, None, None, Some(handle_only_fp))
            {
                return Some(ResolvedEventLocation {
                    root_label: hit.entry.root_label.clone(),
                    relative_path_root_only: hit.entry.relative_path_root_only.clone(),
                    device_id: Some(hit.entry.device_id),
                    inode: Some(hit.entry.inode),
                    handle_fp: Some(handle_only_fp),
                });
            }

            let key = DirHandleKey {
                handle_type: fid.handle_type,
                handle_bytes: fid.handle_bytes.clone(),
            };
            let dir_meta = self
                .dir_handles
                .get(&key)
                .or_else(|| {
                    if self.mark_scope == MarkScope::InodeDirectory && self.dir_handles.is_empty() {
                        self.single_root_fallback.as_ref()
                    } else {
                        None
                    }
                })
                .cloned();

            let Some(meta) = dir_meta else {
                // Event came from an unwatched directory on the same filesystem (`FAN_MARK_FILESYSTEM`).
                self.counters.outside_scope_filtered =
                    self.counters.outside_scope_filtered.saturating_add(1);
                return None;
            };

            let outcome = match fid.untrusted_name.as_deref() {
                Some(name_bytes) => self
                    .scope
                    .evaluate_dfid_name(&meta.canonical_path, name_bytes),
                None => self
                    .scope
                    .evaluate_full_path(meta.canonical_path.as_os_str().as_encoded_bytes()),
            };

            return self.handle_path_outcome(
                outcome,
                Some(if meta.device_id != 0 {
                    meta.device_id
                } else {
                    fid.fsid_u64()
                }),
                Some(fid.entry_fingerprint()),
                Some(handle_only_fp),
            );
        }

        // Case B: Event file descriptor attached (`meta.fd >= 0`, fallback when DFID_NAME disabled).
        if let Some(ref event_fd) = rec.event_fd {
            let (dev_id, ino) = match fstat_event_fd(event_fd) {
                Some((d, i)) => (Some(d), Some(i)),
                None => (None, None),
            };
            let Some(raw_path) = readlink_event_fd(event_fd) else {
                self.counters.outside_scope_filtered =
                    self.counters.outside_scope_filtered.saturating_add(1);
                return None;
            };
            let outcome = self.scope.evaluate_full_path(&raw_path);
            return self.handle_path_outcome(outcome, dev_id, ino, None);
        }

        None
    }

    fn handle_path_outcome(
        &mut self,
        outcome: PathGuardOutcome,
        device_id: Option<u64>,
        inode: Option<u64>,
        handle_fp: Option<u64>,
    ) -> Option<ResolvedEventLocation> {
        match outcome {
            PathGuardOutcome::InScope {
                root_label,
                relative_path_root_only,
                ..
            } => Some(ResolvedEventLocation {
                root_label,
                relative_path_root_only,
                device_id,
                inode,
                handle_fp,
            }),
            PathGuardOutcome::Excluded { .. } => {
                self.counters.ignore_excluded_events =
                    self.counters.ignore_excluded_events.saturating_add(1);
                self.failsafe.record_excluded_event();
                None
            }
            PathGuardOutcome::OutsideScope => {
                self.counters.outside_scope_filtered =
                    self.counters.outside_scope_filtered.saturating_add(1);
                None
            }
            PathGuardOutcome::TraversalRejected | PathGuardOutcome::SymlinkEscapeRejected => {
                self.counters.unsafe_path_rejected =
                    self.counters.unsafe_path_rejected.saturating_add(1);
                None
            }
        }
    }

    fn push_normalized(&mut self, event: FileEvent, now_ns: u64) -> usize {
        let seq = self.next_sequence_id;
        self.next_sequence_id = self.next_sequence_id.saturating_add(1);

        let Ok(envelope) = EventEnvelope::new(seq, event) else {
            self.counters.parse_errors = self.counters.parse_errors.saturating_add(1);
            return 0;
        };

        match self.queue.try_push(envelope) {
            QueuePushOutcome::Enqueued => {
                self.counters.normalized_events_emitted =
                    self.counters.normalized_events_emitted.saturating_add(1);
                1
            }
            QueuePushOutcome::DroppedOverflow { .. } => {
                self.counters.userspace_dropped_events =
                    self.counters.userspace_dropped_events.saturating_add(1);
                self.failsafe.record_userspace_drop(now_ns, 1);
                0
            }
        }
    }

    fn try_watch_new_subdir(&mut self, root_label: &str, relative_path: &str) {
        if relative_path.is_empty() {
            return;
        }
        let Some(root_base) = self
            .scope
            .roots()
            .iter()
            .find(|r| r.label == root_label)
            .map(|r| r.canonical_path.clone())
        else {
            return;
        };

        let mut candidate = root_base.clone();
        for comp in Path::new(relative_path).components() {
            match comp {
                Component::Normal(part) => candidate.push(part),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => return,
            }
        }

        let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return;
        }
        let Ok(canonical) = std::fs::canonicalize(&candidate) else {
            return;
        };
        if !canonical.starts_with(&root_base) || is_path_excluded(&self.scope, &canonical) {
            return;
        }

        if let Some(key) = capture_dir_handle(&canonical)
            && !self.dir_handles.contains_key(&key)
            && add_notify_mark(
                &self.fan_fd,
                &canonical,
                false,
                CURATED_NOTIFY_MASK_FILESYSTEM,
                CURATED_NOTIFY_MASK_INODE,
            )
            .is_ok()
        {
            let dev_id = std::fs::metadata(&canonical).map(|m| m.dev()).unwrap_or(0);
            self.dir_handles.insert(
                key,
                MarkedDirMeta {
                    canonical_path: canonical.clone(),
                    device_id: dev_id,
                },
            );
        }

        watch_existing_subdirectories(
            &self.fan_fd,
            &self.scope,
            &mut self.dir_handles,
            &root_base,
            &canonical,
        );
    }
}

fn is_path_excluded(scope: &ProtectedScope, candidate: &Path) -> bool {
    scope
        .cyrowall_exclusions()
        .iter()
        .chain(scope.user_exclusions().iter())
        .any(|ex| candidate.starts_with(ex))
}

/// Iteratively marks existing non-symlink subdirectories inside `root_base` starting at `start_dir`,
/// bounded by [`MAX_CACHED_DIR_HANDLES`] so directory-scoped mode covers nested trees safely.
fn watch_existing_subdirectories(
    fan_fd: &std::os::fd::OwnedFd,
    scope: &ProtectedScope,
    dir_handles: &mut HashMap<DirHandleKey, MarkedDirMeta>,
    root_base: &Path,
    start_dir: &Path,
) {
    let mut stack = vec![start_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if dir_handles.len() >= MAX_CACHED_DIR_HANDLES {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if dir_handles.len() >= MAX_CACHED_DIR_HANDLES {
                break;
            }
            // `entry.file_type()` does NOT follow symlinks.
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let path = entry.path();
            if is_path_excluded(scope, &path) {
                continue;
            }
            let Ok(canonical) = std::fs::canonicalize(&path) else {
                continue;
            };
            if !canonical.starts_with(root_base) || is_path_excluded(scope, &canonical) {
                continue;
            }
            let Some(key) = capture_dir_handle(&canonical) else {
                continue;
            };
            if dir_handles.contains_key(&key) {
                continue;
            }
            if add_notify_mark(
                fan_fd,
                &canonical,
                false,
                CURATED_NOTIFY_MASK_FILESYSTEM,
                CURATED_NOTIFY_MASK_INODE,
            )
            .is_ok()
            {
                let dev_id = std::fs::metadata(&canonical).map(|m| m.dev()).unwrap_or(0);
                dir_handles.insert(
                    key,
                    MarkedDirMeta {
                        canonical_path: canonical.clone(),
                        device_id: dev_id,
                    },
                );
                stack.push(canonical);
            }
        }
    }
}

impl FanotifyObserver for LinuxFanotifyObserver {
    fn permission_gating_active(&self) -> bool {
        // Mathematically impossible for `LinuxFanotifyObserver` (`FAN_CLASS_NOTIF`).
        false
    }

    fn dropped_events(&self) -> u64 {
        self.failsafe.total_dropped_events()
    }
}

impl NotificationEventStream for LinuxFanotifyObserver {
    fn poll_batch(&mut self, timeout_ms: u32) -> Result<usize, CyroWallError> {
        let mut total_enqueued = 0usize;
        let mut current_timeout = timeout_ms.min(i32::MAX as u32) as i32;

        while total_enqueued < self.max_batch_events {
            let Some(batch) =
                poll_and_read_batch(&self.fan_fd, &mut self.read_buf, current_timeout)?
            else {
                break;
            };
            self.counters.parse_errors = self
                .counters
                .parse_errors
                .saturating_add(batch.parse_errors as u64);
            for rec in batch.records {
                total_enqueued = total_enqueued.saturating_add(self.normalize_and_enqueue(rec));
            }
            // Subsequent drains in the same batch call are non-blocking.
            current_timeout = 0;
        }

        Ok(total_enqueued)
    }

    fn pop_event(&mut self) -> Option<EventEnvelope> {
        self.queue.pop()
    }

    fn health(&self) -> ServiceHealth {
        self.failsafe.health()
    }

    fn counters(&self) -> FanotifyCounters {
        self.counters
    }
}
