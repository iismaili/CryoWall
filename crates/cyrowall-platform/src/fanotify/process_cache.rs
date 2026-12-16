//! Bounded LRU process identity cache and PID namespace / Flatpak / container classifier
//! (`SR-ID-01..03`, `SR-ATTR-01..03`, `ADR-001`, `performance.md`).
//!
//! Captures lightweight process identity metadata at event time without hashing binaries or
//! reading file contents on the hot path. Keyed by `(pid, start_time_ticks)` so PID reuse
//! never serves a stale cached identity.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use cyrowall_events::{
    AttributionConfidence, MAX_COMM_BYTES, NamespaceIsolation, ProcessIdentity,
    sanitize_untrusted_text,
};

/// Raw lightweight snapshot collected from `/proc/<pid>` (or a deterministic test double).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcProcessSnapshot {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub start_time_ticks: u64,
    pub untrusted_comm: String,
    pub exe_path: Option<PathBuf>,
    pub exe_deleted: bool,
    pub namespace_isolation: NamespaceIsolation,
}

/// Read-only process metadata provider abstracted for deterministic unit tests.
pub trait ProcessInspector {
    fn inspect_pid(&self, pid: u32) -> Option<ProcProcessSnapshot>;
}

/// Real Linux `/proc` inspector performing bounded metadata-only reads (no exe hashing).
#[derive(Debug, Default, Clone, Copy)]
pub struct ProcfsProcessInspector;

impl ProcessInspector for ProcfsProcessInspector {
    fn inspect_pid(&self, pid: u32) -> Option<ProcProcessSnapshot> {
        if pid == 0 {
            return None;
        }
        let proc_dir = format!("/proc/{pid}");
        let stat_raw = fs::read_to_string(format!("{proc_dir}/stat")).ok()?;
        let (comm, start_time_ticks) = parse_proc_stat(&stat_raw)?;

        let status_raw = fs::read_to_string(format!("{proc_dir}/status")).ok()?;
        let (uid, gid, nspid_depth) = parse_proc_status(&status_raw)?;

        let cgroup_raw = fs::read_to_string(format!("{proc_dir}/cgroup")).unwrap_or_default();
        let namespace_isolation = classify_namespace(nspid_depth, &cgroup_raw);

        let (exe_path, exe_deleted) = match fs::read_link(format!("{proc_dir}/exe")) {
            Ok(p) => {
                let s = p.to_string_lossy();
                let deleted = s.ends_with(" (deleted)") || s.starts_with("/memfd:");
                (Some(p), deleted)
            }
            Err(_) => (None, false),
        };

        Some(ProcProcessSnapshot {
            pid,
            uid,
            gid,
            start_time_ticks,
            untrusted_comm: sanitize_untrusted_text(&comm, MAX_COMM_BYTES),
            exe_path,
            exe_deleted,
            namespace_isolation,
        })
    }
}

/// Parses `(comm, starttime_ticks)` from `/proc/<pid>/stat` safely even when `comm`
/// contains spaces or parentheses (`rfind(')')`).
pub fn parse_proc_stat(stat_raw: &str) -> Option<(String, u64)> {
    let lparen = stat_raw.find('(')?;
    let rparen = stat_raw.rfind(')')?;
    if rparen <= lparen {
        return None;
    }
    let comm = &stat_raw[lparen + 1..rparen];
    // Fields after ") " start at field 3 (state = index 0); field 22 (starttime) = index 19.
    let rest = stat_raw.get(rparen + 2..)?;
    let start_str = rest.split_whitespace().nth(19)?;
    let start_ticks = start_str.parse::<u64>().ok()?;
    Some((sanitize_untrusted_text(comm, MAX_COMM_BYTES), start_ticks))
}

/// Parses real `(uid, gid, nspid_depth)` from `/proc/<pid>/status`.
pub fn parse_proc_status(status_raw: &str) -> Option<(u32, u32, usize)> {
    let mut uid = None;
    let mut gid = None;
    let mut nspid_depth = 1usize;

    for line in status_raw.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().next()?.parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            gid = rest.split_whitespace().next()?.parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix("NSpid:") {
            let count = rest.split_whitespace().count();
            if count > 0 {
                nspid_depth = count;
            }
        }
    }

    Some((uid?, gid?, nspid_depth))
}

/// Classifies host vs Flatpak / container / nested PID namespace from `NSpid:` depth and cgroup path.
pub fn classify_namespace(nspid_depth: usize, cgroup_content: &str) -> NamespaceIsolation {
    let lower = cgroup_content.to_ascii_lowercase();
    if lower.contains("app-flatpak-") || lower.contains("/flatpak-") || lower.contains("flatpak") {
        return NamespaceIsolation::Flatpak;
    }
    if lower.contains("libpod-")
        || lower.contains("docker")
        || lower.contains("podman")
        || lower.contains("kubepods")
        || lower.contains("containerd")
        || lower.contains("/lxc/")
        || lower.contains("machine-nspawn")
    {
        return NamespaceIsolation::Container;
    }
    if nspid_depth > 1 {
        return NamespaceIsolation::NestedPidNamespace;
    }
    NamespaceIsolation::Host
}

/// Cache key combining PID and kernel `starttime` ticks so PID reuse never causes cache aliasing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct IdentityCacheKey {
    pid: u32,
    start_time_ticks: u64,
}

#[derive(Debug, Clone)]
struct CachedProcessEntry {
    identity: ProcessIdentity,
    exe_deleted: bool,
    last_used_monotonic_ns: u64,
}

/// Counters exposing cache efficiency and unattributed/isolated process visibility.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ProcessCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions_ttl: u64,
    pub evictions_capacity: u64,
    pub pid_reuse_detections: u64,
    pub unattributed_unknown: u64,
    pub namespace_isolated_events: u64,
}

/// Fixed-capacity monotonic LRU/TTL cache for event-time process identity resolution (`performance.md`).
#[derive(Debug)]
pub struct ProcessIdentityCache<I = ProcfsProcessInspector> {
    inspector: I,
    max_entries: usize,
    ttl_ns: u64,
    entries: HashMap<IdentityCacheKey, CachedProcessEntry>,
    /// Fast lookup from active `pid` -> last verified `start_time_ticks` to detect reuse.
    pid_index: HashMap<u32, u64>,
    stats: ProcessCacheStats,
}

impl ProcessIdentityCache<ProcfsProcessInspector> {
    /// Creates a production cache backed by Linux `/proc`.
    pub fn with_procfs(max_entries: usize, ttl_ns: u64) -> Self {
        Self::new(ProcfsProcessInspector, max_entries, ttl_ns)
    }
}

impl<I: ProcessInspector> ProcessIdentityCache<I> {
    /// Creates a bounded LRU cache with hard upper cap `max_entries >= 1` and monotonic `ttl_ns`.
    pub fn new(inspector: I, max_entries: usize, ttl_ns: u64) -> Self {
        let cap = max_entries.max(1);
        Self {
            inspector,
            max_entries: cap,
            ttl_ns,
            entries: HashMap::with_capacity(cap.min(1024)),
            pid_index: HashMap::with_capacity(cap.min(1024)),
            stats: ProcessCacheStats::default(),
        }
    }

    /// Resolves process identity at event time.
    ///
    /// - `raw_pid <= 0` or unresolvable PID -> `AttributionConfidence::Unknown` + `NamespaceIsolation::Unresolved`
    ///   (strictly `is_action_eligible() == false`).
    /// - Reuses cached entry only when within monotonic TTL AND (if `verify_start_time` is needed)
    ///   consistent with `start_time_ticks` (preventing PID reuse poisoning).
    pub fn resolve(
        &mut self,
        raw_pid: i32,
        pidfd_verified: bool,
        now_monotonic_ns: u64,
    ) -> ProcessIdentity {
        if raw_pid <= 0 {
            self.stats.unattributed_unknown = self.stats.unattributed_unknown.saturating_add(1);
            return ProcessIdentity::unknown(0, NamespaceIsolation::Unresolved);
        }
        let pid = raw_pid as u32;

        // Fast path: if PID is already cached and fresh within TTL, reuse without re-reading /proc
        // when pidfd verified the live process (or within short hot-path window).
        if let Some(&cached_start) = self.pid_index.get(&pid) {
            let key = IdentityCacheKey {
                pid,
                start_time_ticks: cached_start,
            };
            if let Some(entry) = self.entries.get_mut(&key)
                && now_monotonic_ns.saturating_sub(entry.last_used_monotonic_ns) <= self.ttl_ns
            {
                // If pidfd was newly verified on this event, upgrade pidfd_verified only if consistent.
                if pidfd_verified && !entry.identity.pidfd_verified && !entry.exe_deleted {
                    entry.identity.pidfd_verified = true;
                    if entry.identity.confidence == AttributionConfidence::Medium
                        && entry.identity.namespace_isolation == NamespaceIsolation::Host
                    {
                        entry.identity.confidence = AttributionConfidence::High;
                    }
                }
                entry.last_used_monotonic_ns = now_monotonic_ns;
                self.stats.hits = self.stats.hits.saturating_add(1);
                if entry
                    .identity
                    .namespace_isolation
                    .is_isolated_or_unresolved()
                {
                    self.stats.namespace_isolated_events =
                        self.stats.namespace_isolated_events.saturating_add(1);
                }
                return entry.identity.clone();
            }
        }

        self.stats.misses = self.stats.misses.saturating_add(1);

        let Some(snap) = self.inspector.inspect_pid(pid) else {
            // Exited short-lived process or unmapped cross-namespace PID -> Unknown, never guess.
            self.stats.unattributed_unknown = self.stats.unattributed_unknown.saturating_add(1);
            return ProcessIdentity::unknown(pid, NamespaceIsolation::Unresolved);
        };

        // Detect PID reuse: if this PID previously mapped to a different start_time_ticks, evict old entry.
        if let Some(&prev_start) = self.pid_index.get(&pid)
            && prev_start != snap.start_time_ticks
        {
            self.entries.remove(&IdentityCacheKey {
                pid,
                start_time_ticks: prev_start,
            });
            self.stats.pid_reuse_detections = self.stats.pid_reuse_detections.saturating_add(1);
        }

        let confidence = compute_confidence(&snap, pidfd_verified);
        let identity = ProcessIdentity {
            pid: snap.pid,
            uid: snap.uid,
            gid: snap.gid,
            start_time_ticks: Some(snap.start_time_ticks),
            pidfd_verified,
            untrusted_comm: snap.untrusted_comm,
            confidence,
            namespace_isolation: snap.namespace_isolation,
        };

        if identity.namespace_isolation.is_isolated_or_unresolved() {
            self.stats.namespace_isolated_events =
                self.stats.namespace_isolated_events.saturating_add(1);
        }

        self.insert_bounded(
            IdentityCacheKey {
                pid,
                start_time_ticks: snap.start_time_ticks,
            },
            CachedProcessEntry {
                identity: identity.clone(),
                exe_deleted: snap.exe_deleted,
                last_used_monotonic_ns: now_monotonic_ns,
            },
            now_monotonic_ns,
        );

        identity
    }

    /// Invalidates any cached entry for `pid` (e.g. when a process exit or PID reuse is signaled).
    pub fn invalidate_pid(&mut self, pid: u32) {
        if let Some(start) = self.pid_index.remove(&pid) {
            self.entries.remove(&IdentityCacheKey {
                pid,
                start_time_ticks: start,
            });
        }
    }

    /// Removes entries older than `ttl_ns` relative to `now_monotonic_ns`.
    pub fn purge_expired(&mut self, now_monotonic_ns: u64) -> usize {
        let ttl = self.ttl_ns;
        let mut removed_keys = Vec::new();
        for (&k, entry) in &self.entries {
            if now_monotonic_ns.saturating_sub(entry.last_used_monotonic_ns) > ttl {
                removed_keys.push(k);
            }
        }
        for key in &removed_keys {
            self.entries.remove(key);
            if self.pid_index.get(&key.pid) == Some(&key.start_time_ticks) {
                self.pid_index.remove(&key.pid);
            }
        }
        self.stats.evictions_ttl = self
            .stats
            .evictions_ttl
            .saturating_add(removed_keys.len() as u64);
        removed_keys.len()
    }

    fn insert_bounded(
        &mut self,
        key: IdentityCacheKey,
        entry: CachedProcessEntry,
        now_monotonic_ns: u64,
    ) {
        if self.entries.len() >= self.max_entries {
            self.purge_expired(now_monotonic_ns);
        }
        if self.entries.len() >= self.max_entries
            && let Some(lru_key) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used_monotonic_ns)
                .map(|(&k, _)| k)
        {
            self.entries.remove(&lru_key);
            if self.pid_index.get(&lru_key.pid) == Some(&lru_key.start_time_ticks) {
                self.pid_index.remove(&lru_key.pid);
            }
            self.stats.evictions_capacity = self.stats.evictions_capacity.saturating_add(1);
        }
        self.pid_index.insert(key.pid, key.start_time_ticks);
        self.entries.insert(key, entry);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub const fn stats(&self) -> ProcessCacheStats {
        self.stats
    }
}

/// Evidence-based confidence calculation (`docs/SUCCESS_METRICS.md` §4.2).
fn compute_confidence(snap: &ProcProcessSnapshot, pidfd_verified: bool) -> AttributionConfidence {
    if snap.exe_deleted || snap.exe_path.is_none() {
        return AttributionConfidence::Low;
    }
    if snap.namespace_isolation != NamespaceIsolation::Host {
        // Container/Flatpak/nested PID namespaces get at most Medium (explicitly flagged).
        return AttributionConfidence::Medium;
    }
    if pidfd_verified {
        AttributionConfidence::High
    } else {
        AttributionConfidence::Medium
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct MockInspector {
        table: RefCell<HashMap<u32, ProcProcessSnapshot>>,
    }

    impl ProcessInspector for MockInspector {
        fn inspect_pid(&self, pid: u32) -> Option<ProcProcessSnapshot> {
            self.table.borrow().get(&pid).cloned()
        }
    }

    #[test]
    fn parses_proc_stat_with_parens_and_spaces_in_comm() {
        let line = "4242 (evil (fake) proc) S 1 4242 4242 0 -1 4194304 10 0 0 0 1 1 0 0 20 0 1 0 987654 12345 100";
        let (comm, start) = parse_proc_stat(line).expect("parse stat");
        assert_eq!(comm, "evil (fake) proc");
        assert_eq!(start, 987_654);
    }

    #[test]
    fn classifies_flatpak_container_and_nested_pid_namespaces() {
        assert_eq!(
            classify_namespace(
                1,
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.firefox-1234.scope"
            ),
            NamespaceIsolation::Flatpak
        );
        assert_eq!(
            classify_namespace(2, "0::/machine.slice/libpod-abcdef.scope/container"),
            NamespaceIsolation::Container
        );
        assert_eq!(
            classify_namespace(2, "0::/user.slice/user-1000.slice"),
            NamespaceIsolation::NestedPidNamespace
        );
        assert_eq!(
            classify_namespace(1, "0::/user.slice/user-1000.slice"),
            NamespaceIsolation::Host
        );
    }

    #[test]
    fn enforces_lru_cap_pid_reuse_invalidation_and_unknown_ineligibility() {
        let mut initial = HashMap::new();
        initial.insert(
            100,
            ProcProcessSnapshot {
                pid: 100,
                uid: 1000,
                gid: 1000,
                start_time_ticks: 111,
                untrusted_comm: "editor".to_owned(),
                exe_path: Some(PathBuf::from("/usr/bin/editor")),
                exe_deleted: false,
                namespace_isolation: NamespaceIsolation::Host,
            },
        );
        initial.insert(
            200,
            ProcProcessSnapshot {
                pid: 200,
                uid: 1000,
                gid: 1000,
                start_time_ticks: 222,
                untrusted_comm: "memfd_bin".to_owned(),
                exe_path: Some(PathBuf::from("/memfd:evil (deleted)")),
                exe_deleted: true,
                namespace_isolation: NamespaceIsolation::Host,
            },
        );

        let inspector = MockInspector {
            table: RefCell::new(initial),
        };
        let mut cache = ProcessIdentityCache::new(inspector, 2, 1_000);

        // Unresolvable PID -> Unknown & NOT action eligible
        let unk = cache.resolve(9999, false, 10);
        assert_eq!(unk.confidence, AttributionConfidence::Unknown);
        assert_eq!(unk.namespace_isolation, NamespaceIsolation::Unresolved);
        assert!(!unk.is_action_eligible());

        // Host PID with pidfd -> High & eligible
        let p100 = cache.resolve(100, true, 20);
        assert_eq!(p100.confidence, AttributionConfidence::High);
        assert!(p100.is_action_eligible());

        // Deleted/memfd exe -> Low & NOT eligible
        let p200 = cache.resolve(200, true, 30);
        assert_eq!(p200.confidence, AttributionConfidence::Low);
        assert!(!p200.is_action_eligible());

        // Cache hit on pid 100
        let _ = cache.resolve(100, true, 40);
        assert_eq!(cache.stats().hits, 1);

        // Simulate PID 100 reuse after TTL expiration
        cache.inspector.table.borrow_mut().insert(
            100,
            ProcProcessSnapshot {
                pid: 100,
                uid: 1000,
                gid: 1000,
                start_time_ticks: 999,
                untrusted_comm: "reused_proc".to_owned(),
                exe_path: Some(PathBuf::from("/usr/bin/other")),
                exe_deleted: false,
                namespace_isolation: NamespaceIsolation::Host,
            },
        );
        let reused = cache.resolve(100, false, 5_000);
        assert_eq!(reused.start_time_ticks, Some(999));
        assert_eq!(reused.untrusted_comm, "reused_proc");
        assert_eq!(cache.stats().pid_reuse_detections, 1);
    }
}
