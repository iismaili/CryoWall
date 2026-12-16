//! Fixed-memory, O(1) per-event monotonic sliding-window trackers for processes and
//! cgroup/session/parent groups (`SR-DOS-01`, `SR-RESP-05`, `performance.md`).
//!
//! Design properties:
//! - Uses strictly monotonic nanosecond timestamps (`FileEvent::monotonic_ns`).
//! - Fixed inline ring of `WINDOW_BUCKETS` (32) buckets per entity: zero heap allocations on update.
//! - Fixed inline distinct-file (`64` slots), distinct-dir (`32` slots), and rename-extension (`8` slots)
//!   trackers per entity: bounded memory and constant-time operations.
//! - Intrusive-index `BoundedLruTable` provides true O(1) lookup, touch, and eviction even under
//!   high-cardinality PID floods (never degrades to O(N) scans).

use std::collections::HashMap;
use std::hash::Hash;

use cyrowall_events::{EventKind, FileEvent, ProcessIdentity};

use crate::detection::entropy::EntropyObservation;

/// Fixed number of monotonic ring buckets covering `window_ns`.
pub const WINDOW_BUCKETS: usize = 32;

/// Fixed per-process capacity for distinct modified files in the active window.
pub const MAX_DISTINCT_FILES_SLOTS: usize = 64;

/// Fixed per-process capacity for distinct modified directories in the active window.
pub const MAX_DISTINCT_DIRS_SLOTS: usize = 32;

/// Fixed per-group capacity for distinct contributing processes (`SR-RESP-05`).
pub const MAX_GROUP_MEMBERS_SLOTS: usize = 16;

/// Fixed per-process capacity for correlating `MovedFrom` -> `MovedTo` extension transitions.
pub const MAX_RECENT_RENAMES: usize = 8;

/// Process key preventing PID reuse aliasing (`SR-ID-01..02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcessKey {
    /// Verified `(pid, start_time_ticks)` pair; immune to PID reuse.
    Verified { pid: u32, start_time_ticks: u64 },
    /// Fallback key when `start_time_ticks` was unavailable (strictly non-action-eligible).
    Unverified { pid: u32 },
}

impl ProcessKey {
    /// Derives a collision-safe process key from an event's [`ProcessIdentity`].
    pub const fn from_identity(id: &ProcessIdentity) -> Self {
        match id.start_time_ticks {
            Some(start_time_ticks) => Self::Verified {
                pid: id.pid,
                start_time_ticks,
            },
            None => Self::Unverified { pid: id.pid },
        }
    }

    pub const fn pid(self) -> u32 {
        match self {
            Self::Verified { pid, .. } | Self::Unverified { pid } => pid,
        }
    }
}

/// Group aggregation key for catching slow-parallel multi-process fan-out (`SR-RESP-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GroupKey {
    /// Hashed cgroup v2 path / systemd scope.
    Cgroup(u64),
    /// Login session `(uid, session_id)`.
    Session { uid: u32, session_id: u32 },
    /// Parent process `(ppid, parent_start_time_ticks)`.
    Parent { ppid: u32, parent_start_ticks: u64 },
}

/// Deterministic non-cryptographic 64-bit FNV-1a hash used strictly for bounded in-memory sketches.
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if hash == 0 { 1 } else { hash }
}

/// Hashes `(device_id, inode)` or fallback `(root_label, relative_path)` into a non-zero `u64`.
pub fn file_fingerprint(event: &FileEvent) -> u64 {
    if let (Some(dev), Some(ino)) = (event.device_id, event.inode) {
        let mut buf = [0u8; 16];
        buf[..8].copy_from_slice(&dev.to_le_bytes());
        buf[8..].copy_from_slice(&ino.to_le_bytes());
        return fnv1a_64(&buf);
    }
    let mut h = fnv1a_64(event.protected_root_label.as_bytes());
    if let Some(ref rel) = event.relative_path_root_only {
        h ^= fnv1a_64(rel.as_bytes()).rotate_left(17);
    }
    if h == 0 { 1 } else { h }
}

/// Hashes the parent directory of an event (`protected_root_label` + parent dir of `relative_path_root_only`).
pub fn dir_fingerprint(event: &FileEvent) -> u64 {
    let mut h = fnv1a_64(event.protected_root_label.as_bytes());
    if let Some(ref rel) = event.relative_path_root_only
        && let Some((parent, _)) = rel.rsplit_once('/')
        && !parent.is_empty()
    {
        h ^= fnv1a_64(parent.as_bytes()).rotate_left(13);
    }
    if h == 0 { 1 } else { h }
}

/// Extracts the normalized lowercase extension (without leading dot) from a relative path, if any.
pub fn extract_extension(rel_path: Option<&str>) -> Option<&str> {
    let path = rel_path?;
    let filename = path.rsplit('/').next().unwrap_or(path);
    let dot_idx = filename.rfind('.')?;
    if dot_idx == 0 || dot_idx + 1 >= filename.len() {
        return None;
    }
    let ext = &filename[dot_idx + 1..];
    if ext.len() > 24 {
        return None;
    }
    Some(ext)
}

/// Detects double-extension staging patterns like `report.docx.locked` / `photo.jpg.enc`
/// (contributes only bounded weight; never trusted alone).
pub fn has_double_extension_append(rel_path: Option<&str>) -> bool {
    let Some(path) = rel_path else {
        return false;
    };
    let filename = path.rsplit('/').next().unwrap_or(path);
    let mut parts = filename.rsplit('.');
    let Some(last) = parts.next() else {
        return false;
    };
    let Some(prev) = parts.next() else {
        return false;
    };
    // Require a non-empty stem before `prev` (e.g., `doc.pdf.enc`, not `.hidden.txt`)
    let Some(stem) = parts.next() else {
        return false;
    };
    if stem.is_empty() || last.is_empty() || prev.is_empty() {
        return false;
    }
    // Exclude standard archive double extensions (`.tar.gz`, `.tar.xz`, `.tar.zst`, `.tar.bz2`)
    if prev.eq_ignore_ascii_case("tar")
        && matches!(
            last.to_ascii_lowercase().as_str(),
            "gz" | "xz" | "zst" | "bz2" | "lz4"
        )
    {
        return false;
    }
    // Check if `prev` looks like a common user document/media extension and `last` is different
    let prev_lower = prev.to_ascii_lowercase();
    let is_user_doc_ext = matches!(
        prev_lower.as_str(),
        "txt"
            | "doc"
            | "docx"
            | "odt"
            | "pdf"
            | "xls"
            | "xlsx"
            | "ods"
            | "ppt"
            | "pptx"
            | "jpg"
            | "jpeg"
            | "png"
            | "csv"
            | "md"
            | "json"
            | "xml"
            | "sql"
            | "db"
            | "rs"
            | "py"
    );
    let last_lower = last.to_ascii_lowercase();
    let is_benign_backup_suffix = matches!(last_lower.as_str(), "bak" | "orig" | "swp" | "tmp");
    is_user_doc_ext && last_lower != prev_lower && !is_benign_backup_suffix
}

/// Per-bucket behavioral counters (all fixed-width `u32` with saturating arithmetic).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct WindowCounters {
    pub write_ops: u32,
    pub close_write_ops: u32,
    pub create_ops: u32,
    pub delete_ops: u32,
    pub rename_ops: u32,
    pub ext_change_ops: u32,
    pub canary_write_ops: u32,
    pub canary_read_ops: u32,
    pub suspicious_entropy_ops: u32,
    pub benign_high_entropy_ops: u32,
    pub magic_destroyed_ops: u32,
    pub total_events: u32,
}

impl WindowCounters {
    fn add_assign(&mut self, other: &Self) {
        self.write_ops = self.write_ops.saturating_add(other.write_ops);
        self.close_write_ops = self.close_write_ops.saturating_add(other.close_write_ops);
        self.create_ops = self.create_ops.saturating_add(other.create_ops);
        self.delete_ops = self.delete_ops.saturating_add(other.delete_ops);
        self.rename_ops = self.rename_ops.saturating_add(other.rename_ops);
        self.ext_change_ops = self.ext_change_ops.saturating_add(other.ext_change_ops);
        self.canary_write_ops = self.canary_write_ops.saturating_add(other.canary_write_ops);
        self.canary_read_ops = self.canary_read_ops.saturating_add(other.canary_read_ops);
        self.suspicious_entropy_ops = self
            .suspicious_entropy_ops
            .saturating_add(other.suspicious_entropy_ops);
        self.benign_high_entropy_ops = self
            .benign_high_entropy_ops
            .saturating_add(other.benign_high_entropy_ops);
        self.magic_destroyed_ops = self
            .magic_destroyed_ops
            .saturating_add(other.magic_destroyed_ops);
        self.total_events = self.total_events.saturating_add(other.total_events);
    }

    fn sub_assign(&mut self, other: &Self) {
        self.write_ops = self.write_ops.saturating_sub(other.write_ops);
        self.close_write_ops = self.close_write_ops.saturating_sub(other.close_write_ops);
        self.create_ops = self.create_ops.saturating_sub(other.create_ops);
        self.delete_ops = self.delete_ops.saturating_sub(other.delete_ops);
        self.rename_ops = self.rename_ops.saturating_sub(other.rename_ops);
        self.ext_change_ops = self.ext_change_ops.saturating_sub(other.ext_change_ops);
        self.canary_write_ops = self.canary_write_ops.saturating_sub(other.canary_write_ops);
        self.canary_read_ops = self.canary_read_ops.saturating_sub(other.canary_read_ops);
        self.suspicious_entropy_ops = self
            .suspicious_entropy_ops
            .saturating_sub(other.suspicious_entropy_ops);
        self.benign_high_entropy_ops = self
            .benign_high_entropy_ops
            .saturating_sub(other.benign_high_entropy_ops);
        self.magic_destroyed_ops = self
            .magic_destroyed_ops
            .saturating_sub(other.magic_destroyed_ops);
        self.total_events = self.total_events.saturating_sub(other.total_events);
    }

    /// Total mutating filesystem operations (`close_write + modify + create + rename + delete`).
    pub const fn mutating_ops(&self) -> u32 {
        self.write_ops
            .saturating_add(self.close_write_ops)
            .saturating_add(self.create_ops)
            .saturating_add(self.rename_ops)
            .saturating_add(self.delete_ops)
    }
}

/// Fixed-size inline set of timestamped `u64` fingerprints (zero heap allocation, O(1) bound).
#[derive(Debug, Clone)]
pub struct FixedTimestampSet<const CAP: usize> {
    keys: [u64; CAP],
    seen_ns: [u64; CAP],
}

impl<const CAP: usize> Default for FixedTimestampSet<CAP> {
    fn default() -> Self {
        Self {
            keys: [0; CAP],
            seen_ns: [0; CAP],
        }
    }
}

impl<const CAP: usize> FixedTimestampSet<CAP> {
    /// Inserts or refreshes `key` at `now_ns`, reclaiming any slot expired before `cutoff_ns`
    /// or replacing the oldest slot if full.
    pub fn insert(&mut self, key: u64, now_ns: u64, cutoff_ns: u64) {
        if key == 0 {
            return;
        }
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ns = u64::MAX;

        for i in 0..CAP {
            let k = self.keys[i];
            if k == key {
                self.seen_ns[i] = now_ns;
                return;
            }
            if k == 0 || self.seen_ns[i] < cutoff_ns {
                if free_idx.is_none() {
                    free_idx = Some(i);
                }
            } else if self.seen_ns[i] < oldest_ns {
                oldest_ns = self.seen_ns[i];
                oldest_idx = i;
            }
        }

        let target = free_idx.unwrap_or(oldest_idx);
        self.keys[target] = key;
        self.seen_ns[target] = now_ns;
    }

    /// Counts entries whose `seen_ns >= cutoff_ns`.
    pub fn active_count(&self, cutoff_ns: u64) -> u32 {
        let mut count = 0u32;
        for i in 0..CAP {
            if self.keys[i] != 0 && self.seen_ns[i] >= cutoff_ns {
                count += 1;
            }
        }
        count
    }
}

/// Fixed ring buffer tracking recent `MovedFrom` extensions to correlate with `MovedTo`.
#[derive(Debug, Default, Clone)]
struct RecentRenameTracker {
    entries: [(u64, u64, u64); MAX_RECENT_RENAMES], // (dir_fp, ext_hash, ts_ns)
    cursor: usize,
}

impl RecentRenameTracker {
    fn record_moved_from(&mut self, dir_fp: u64, ext_hash: u64, now_ns: u64) {
        self.entries[self.cursor] = (dir_fp, ext_hash, now_ns);
        self.cursor = (self.cursor + 1) % MAX_RECENT_RENAMES;
    }

    /// Returns true if a recent `MovedFrom` in the same directory had a different extension.
    fn match_extension_change(&mut self, dir_fp: u64, new_ext_hash: u64, now_ns: u64) -> bool {
        // Match renames within 2 seconds in the same directory.
        let cutoff = now_ns.saturating_sub(2_000_000_000);
        for slot in &mut self.entries {
            let (slot_dir, old_ext, ts) = *slot;
            if ts >= cutoff && slot_dir == dir_fp && old_ext != 0 && old_ext != new_ext_hash {
                *slot = (0, 0, 0);
                return true;
            }
        }
        false
    }
}

/// Fixed-memory monotonic ring-bucket sliding window.
#[derive(Debug, Clone)]
pub struct RingBucketWindow {
    bucket_span_ns: u64,
    current_bucket_id: u64,
    initialized: bool,
    buckets: [WindowCounters; WINDOW_BUCKETS],
    totals: WindowCounters,
}

impl RingBucketWindow {
    /// Creates a ring window covering `window_ns` across `WINDOW_BUCKETS` buckets.
    pub fn new(window_ns: u64) -> Self {
        let bucket_span_ns = (window_ns / WINDOW_BUCKETS as u64).max(1_000_000);
        Self {
            bucket_span_ns,
            current_bucket_id: 0,
            initialized: false,
            buckets: [WindowCounters::default(); WINDOW_BUCKETS],
            totals: WindowCounters::default(),
        }
    }

    /// Advances the ring to `now_monotonic_ns`, zeroing expired buckets in O(1) bounded steps (`<= 32`).
    pub fn advance(&mut self, now_monotonic_ns: u64) {
        let bucket_id = now_monotonic_ns / self.bucket_span_ns;
        if !self.initialized {
            self.current_bucket_id = bucket_id;
            self.initialized = true;
            return;
        }
        if bucket_id <= self.current_bucket_id {
            // Non-decreasing monotonic clock (ignore slight out-of-order jitter safely)
            return;
        }
        let delta = bucket_id - self.current_bucket_id;
        if delta >= WINDOW_BUCKETS as u64 {
            self.buckets = [WindowCounters::default(); WINDOW_BUCKETS];
            self.totals = WindowCounters::default();
        } else {
            for step in 1..=delta {
                let idx = ((self.current_bucket_id + step) as usize) % WINDOW_BUCKETS;
                let expired = self.buckets[idx];
                self.totals.sub_assign(&expired);
                self.buckets[idx] = WindowCounters::default();
            }
        }
        self.current_bucket_id = bucket_id;
    }

    /// Adds `delta` counters into the current monotonic bucket in O(1).
    pub fn record(&mut self, now_monotonic_ns: u64, delta: &WindowCounters) {
        self.advance(now_monotonic_ns);
        let idx = (self.current_bucket_id as usize) % WINDOW_BUCKETS;
        self.buckets[idx].add_assign(delta);
        self.totals.add_assign(delta);
    }

    pub const fn totals(&self) -> WindowCounters {
        self.totals
    }
}

/// Complete bounded sliding-window state for a single tracked process.
#[derive(Debug, Clone)]
pub struct ProcessWindowState {
    pub window: RingBucketWindow,
    pub distinct_files: FixedTimestampSet<MAX_DISTINCT_FILES_SLOTS>,
    pub distinct_dirs: FixedTimestampSet<MAX_DISTINCT_DIRS_SLOTS>,
    recent_renames: RecentRenameTracker,
    pub last_seen_ns: u64,
    pub last_identity: Option<ProcessIdentity>,
}

impl ProcessWindowState {
    pub fn new(window_ns: u64, now_ns: u64) -> Self {
        Self {
            window: RingBucketWindow::new(window_ns),
            distinct_files: FixedTimestampSet::default(),
            distinct_dirs: FixedTimestampSet::default(),
            recent_renames: RecentRenameTracker::default(),
            last_seen_ns: now_ns,
            last_identity: None,
        }
    }

    /// Updates this process's sliding window in O(1) from a single event + optional entropy sample.
    pub fn observe(
        &mut self,
        event: &FileEvent,
        entropy: Option<&EntropyObservation>,
        window_ns: u64,
    ) -> WindowCounters {
        let now_ns = event.monotonic_ns;
        let cutoff_ns = now_ns.saturating_sub(window_ns);
        self.last_seen_ns = self.last_seen_ns.max(now_ns);
        if let Some(ref id) = event.process {
            self.last_identity = Some(id.clone());
        }

        let mut delta = WindowCounters {
            total_events: 1,
            ..WindowCounters::default()
        };

        let dir_fp = dir_fingerprint(event);
        let file_fp = file_fingerprint(event);
        let rel = event.relative_path_root_only.as_deref();
        let ext = extract_extension(rel);
        let ext_hash = ext
            .map(|e| fnv1a_64(e.to_ascii_lowercase().as_bytes()))
            .unwrap_or(0);

        let is_mutating = match event.kind {
            EventKind::CloseWrite => {
                delta.close_write_ops = 1;
                if has_double_extension_append(rel) {
                    delta.ext_change_ops = 1;
                }
                true
            }
            EventKind::Modify => {
                delta.write_ops = 1;
                true
            }
            EventKind::Create => {
                delta.create_ops = 1;
                if has_double_extension_append(rel) {
                    delta.ext_change_ops = 1;
                }
                true
            }
            EventKind::Delete => {
                delta.delete_ops = 1;
                true
            }
            EventKind::MovedFrom => {
                self.recent_renames
                    .record_moved_from(dir_fp, ext_hash, now_ns);
                false
            }
            EventKind::MovedTo => {
                delta.rename_ops = 1;
                if (ext_hash != 0
                    && self
                        .recent_renames
                        .match_extension_change(dir_fp, ext_hash, now_ns))
                    || has_double_extension_append(rel)
                {
                    delta.ext_change_ops = 1;
                }
                true
            }
            EventKind::CanaryTouched => {
                delta.canary_write_ops = 1;
                true
            }
            EventKind::ReadAccess
            | EventKind::OpenPerm
            | EventKind::QueueOverflow
            | EventKind::ProcessFork
            | EventKind::ProcessExec
            | EventKind::ProcessExit
            | EventKind::NetworkConnect => false,
        };

        if event.is_canary {
            match event.kind {
                EventKind::ReadAccess | EventKind::OpenPerm => {
                    delta.canary_read_ops = delta.canary_read_ops.saturating_add(1);
                }
                EventKind::CloseWrite
                | EventKind::Modify
                | EventKind::Create
                | EventKind::Delete
                | EventKind::MovedFrom
                | EventKind::MovedTo => {
                    delta.canary_write_ops = delta.canary_write_ops.saturating_add(1);
                }
                EventKind::CanaryTouched => {} // already counted above
                EventKind::QueueOverflow
                | EventKind::ProcessFork
                | EventKind::ProcessExec
                | EventKind::ProcessExit
                | EventKind::NetworkConnect => {}
            }
        }

        if is_mutating {
            self.distinct_files.insert(file_fp, now_ns, cutoff_ns);
            self.distinct_dirs.insert(dir_fp, now_ns, cutoff_ns);
        }

        if let Some(obs) = entropy {
            if obs.is_suspicious_high_entropy {
                delta.suspicious_entropy_ops = 1;
            }
            if obs.is_benign_high_entropy {
                delta.benign_high_entropy_ops = 1;
            }
            if obs.magic_destroyed {
                delta.magic_destroyed_ops = 1;
            }
        }

        self.window.record(now_ns, &delta);
        delta
    }
}

/// Complete bounded sliding-window state for a cgroup / session / parent group (`SR-RESP-05`).
#[derive(Debug, Clone)]
pub struct GroupWindowState {
    pub window: RingBucketWindow,
    pub distinct_files: FixedTimestampSet<MAX_DISTINCT_FILES_SLOTS>,
    pub distinct_dirs: FixedTimestampSet<MAX_DISTINCT_DIRS_SLOTS>,
    pub distinct_members: FixedTimestampSet<MAX_GROUP_MEMBERS_SLOTS>,
    pub last_seen_ns: u64,
}

impl GroupWindowState {
    pub fn new(window_ns: u64, now_ns: u64) -> Self {
        Self {
            window: RingBucketWindow::new(window_ns),
            distinct_files: FixedTimestampSet::default(),
            distinct_dirs: FixedTimestampSet::default(),
            distinct_members: FixedTimestampSet::default(),
            last_seen_ns: now_ns,
        }
    }

    pub fn observe_delta(
        &mut self,
        member_fp: u64,
        file_fp: u64,
        dir_fp: u64,
        now_ns: u64,
        window_ns: u64,
        delta: &WindowCounters,
    ) {
        let cutoff_ns = now_ns.saturating_sub(window_ns);
        self.last_seen_ns = self.last_seen_ns.max(now_ns);
        self.window.record(now_ns, delta);
        if delta.mutating_ops() > 0 || delta.canary_write_ops > 0 {
            self.distinct_members.insert(member_fp, now_ns, cutoff_ns);
            self.distinct_files.insert(file_fp, now_ns, cutoff_ns);
            self.distinct_dirs.insert(dir_fp, now_ns, cutoff_ns);
        }
    }
}

#[derive(Debug)]
struct LruNode<K, V> {
    key: K,
    value: V,
    last_seen_ns: u64,
    prev: Option<usize>,
    next: Option<usize>,
}

/// True O(1) bounded LRU + monotonic-TTL table with zero `unsafe` code (`SR-DOS-01`, `performance.md`).
#[derive(Debug)]
pub struct BoundedLruTable<K, V> {
    max_entries: usize,
    window_ns: u64,
    index: HashMap<K, usize>,
    nodes: Vec<Option<LruNode<K, V>>>,
    free_slots: Vec<usize>,
    head: Option<usize>, // Most recently used
    tail: Option<usize>, // Least recently used
    evicted_expired: u64,
    evicted_capacity: u64,
}

impl<K, V> BoundedLruTable<K, V>
where
    K: Eq + Hash + Copy,
{
    pub fn new(max_entries: usize, window_ns: u64) -> Self {
        let cap = max_entries.max(1);
        let initial = cap.min(1024);
        Self {
            max_entries: cap,
            window_ns,
            index: HashMap::with_capacity(initial),
            nodes: Vec::with_capacity(initial),
            free_slots: Vec::new(),
            head: None,
            tail: None,
            evicted_expired: 0,
            evicted_capacity: 0,
        }
    }

    /// Returns a mutable reference to `key`'s value, inserting via `create` if absent.
    ///
    /// Strictly O(1): if at capacity, evicts the LRU tail in O(1) and classifies the eviction
    /// as expired vs capacity-forced based on monotonic TTL.
    pub fn get_or_insert_with<F>(&mut self, key: K, now_ns: u64, mut create: F) -> &mut V
    where
        F: FnMut() -> V,
    {
        if let Some(&slot_idx) = self.index.get(&key) {
            self.move_to_front(slot_idx);
            let node = self.nodes[slot_idx].get_or_insert_with(|| LruNode {
                key,
                value: create(),
                last_seen_ns: now_ns,
                prev: None,
                next: None,
            });
            node.last_seen_ns = node.last_seen_ns.max(now_ns);
            return &mut node.value;
        }

        if self.index.len() >= self.max_entries {
            self.evict_tail(now_ns);
        }

        let new_node = LruNode {
            key,
            value: create(),
            last_seen_ns: now_ns,
            prev: None,
            next: self.head,
        };
        let slot_idx = if let Some(reused) = self.free_slots.pop() {
            self.nodes[reused] = Some(new_node);
            reused
        } else {
            let idx = self.nodes.len();
            self.nodes.push(Some(new_node));
            idx
        };

        if let Some(old_head) = self.head
            && let Some(ref mut head_node) = self.nodes[old_head]
        {
            head_node.prev = Some(slot_idx);
        }
        self.head = Some(slot_idx);
        if self.tail.is_none() {
            self.tail = Some(slot_idx);
        }
        self.index.insert(key, slot_idx);

        // `slot_idx` was just populated above; `get_or_insert_with` avoids any `expect`/`unwrap`.
        let fallback_key = key;
        let node = self.nodes[slot_idx].get_or_insert_with(|| LruNode {
            key: fallback_key,
            value: create(),
            last_seen_ns: now_ns,
            prev: None,
            next: None,
        });
        &mut node.value
    }

    /// Non-mutating O(1) lookup by key without changing LRU order.
    pub fn peek(&self, key: &K) -> Option<&V> {
        let &slot_idx = self.index.get(key)?;
        self.nodes
            .get(slot_idx)
            .and_then(|opt| opt.as_ref())
            .map(|n| &n.value)
    }

    /// Explicitly purges expired entries from the LRU tail (bounded by `max_steps` for O(1) latency).
    pub fn purge_expired_bounded(&mut self, now_ns: u64, max_steps: usize) -> usize {
        let mut removed = 0;
        for _ in 0..max_steps {
            let Some(tail_idx) = self.tail else {
                break;
            };
            let is_expired = self.nodes[tail_idx]
                .as_ref()
                .is_some_and(|n| now_ns.saturating_sub(n.last_seen_ns) > self.window_ns);
            if !is_expired {
                break;
            }
            self.evict_tail(now_ns);
            removed += 1;
        }
        removed
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        let (prev, next) = match self.nodes[idx].as_ref() {
            Some(node) => (node.prev, node.next),
            None => return,
        };
        if let Some(p) = prev
            && let Some(ref mut p_node) = self.nodes[p]
        {
            p_node.next = next;
        }
        if let Some(n) = next
            && let Some(ref mut n_node) = self.nodes[n]
        {
            n_node.prev = prev;
        } else {
            self.tail = prev;
        }

        let old_head = self.head;
        if let Some(h) = old_head
            && let Some(ref mut h_node) = self.nodes[h]
        {
            h_node.prev = Some(idx);
        }
        if let Some(ref mut node) = self.nodes[idx] {
            node.prev = None;
            node.next = old_head;
        }
        self.head = Some(idx);
        if self.tail.is_none() {
            self.tail = Some(idx);
        }
    }

    fn evict_tail(&mut self, now_ns: u64) {
        let Some(tail_idx) = self.tail else {
            return;
        };
        let Some(node) = self.nodes[tail_idx].take() else {
            return;
        };
        self.index.remove(&node.key);
        self.tail = node.prev;
        if let Some(new_tail) = self.tail {
            if let Some(ref mut nt) = self.nodes[new_tail] {
                nt.next = None;
            }
        } else {
            self.head = None;
        }
        self.free_slots.push(tail_idx);

        if now_ns.saturating_sub(node.last_seen_ns) > self.window_ns {
            self.evicted_expired = self.evicted_expired.saturating_add(1);
        } else {
            self.evicted_capacity = self.evicted_capacity.saturating_add(1);
        }
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub const fn evicted_expired(&self) -> u64 {
        self.evicted_expired
    }

    pub const fn evicted_capacity(&self) -> u64 {
        self.evicted_capacity
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_bucket_window_expires_monotonically_in_o1() {
        let mut win = RingBucketWindow::new(32_000_000_000); // 1s per bucket
        let d = WindowCounters {
            close_write_ops: 5,
            total_events: 5,
            ..WindowCounters::default()
        };
        win.record(1_000_000_000, &d);
        assert_eq!(win.totals().close_write_ops, 5);

        win.record(10_000_000_000, &d);
        assert_eq!(win.totals().close_write_ops, 10);

        // Advance past 32s so bucket at t=1s expires, leaving t=10s
        win.advance(35_000_000_000);
        assert_eq!(win.totals().close_write_ops, 5);

        // Advance far past everything -> totals zeroed
        win.advance(100_000_000_000);
        assert_eq!(win.totals().close_write_ops, 0);
    }

    #[test]
    fn lru_table_caps_memory_and_distinguishes_expired_vs_capacity_evictions() {
        let mut table: BoundedLruTable<u32, u64> = BoundedLruTable::new(3, 1_000);
        *table.get_or_insert_with(1, 100, || 10) += 1;
        *table.get_or_insert_with(2, 200, || 20) += 1;
        *table.get_or_insert_with(3, 300, || 30) += 1;
        // Touch key 1 so key 2 becomes LRU tail
        *table.get_or_insert_with(1, 350, || 0) += 1;
        // Insert key 4 while all entries are within TTL -> capacity eviction of key 2
        let _ = table.get_or_insert_with(4, 400, || 40);
        assert_eq!(table.len(), 3);
        assert_eq!(table.evicted_capacity(), 1);
        assert_eq!(table.evicted_expired(), 0);

        // Insert key 5 after TTL elapsed -> tail (key 3) is expired eviction
        let _ = table.get_or_insert_with(5, 2_000, || 50);
        assert_eq!(table.len(), 3);
        assert_eq!(table.evicted_expired(), 1);
    }

    #[test]
    fn double_extension_detector_ignores_tar_archives_and_catches_doc_append() {
        assert!(!has_double_extension_append(Some("backup/archive.tar.gz")));
        assert!(!has_double_extension_append(Some("backup/archive.tar.zst")));
        assert!(!has_double_extension_append(Some("docs/report.docx.bak")));
        assert!(has_double_extension_append(Some("docs/report.docx.locked")));
        assert!(has_double_extension_append(Some("photos/family.jpg.enc")));
    }
}
