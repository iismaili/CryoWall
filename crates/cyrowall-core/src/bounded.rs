//! Bounded hot-path queues and monotonic sliding-window process maps (`SR-DOS-01`, `ADR-004`).
//!
//! Every collection enforces a strict compile/construction-time capacity ceiling and
//! surfaces drops/evictions explicitly rather than silently hiding telemetry loss.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

/// Result of attempting to push into [`BoundedRingQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueuePushOutcome {
    /// Item was enqueued without dropping any event.
    Enqueued,
    /// Queue was full; item was rejected and the drop counter incremented (fail-safe visible).
    DroppedOverflow { total_dropped: u64 },
}

/// Fixed-capacity FIFO event queue with explicit drop accounting (`SR-DOS-01`, `ADR-004`).
#[derive(Debug)]
pub struct BoundedRingQueue<T> {
    capacity: usize,
    inner: VecDeque<T>,
    dropped_total: u64,
    enqueued_total: u64,
}

impl<T> BoundedRingQueue<T> {
    /// Creates a new queue with a hard ceiling of `capacity.max(1)` items.
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            inner: VecDeque::with_capacity(cap),
            dropped_total: 0,
            enqueued_total: 0,
        }
    }

    /// Attempts to enqueue `item` in O(1) without growing beyond `capacity`.
    pub fn try_push(&mut self, item: T) -> QueuePushOutcome {
        if self.inner.len() >= self.capacity {
            self.dropped_total = self.dropped_total.saturating_add(1);
            return QueuePushOutcome::DroppedOverflow {
                total_dropped: self.dropped_total,
            };
        }
        self.inner.push_back(item);
        self.enqueued_total = self.enqueued_total.saturating_add(1);
        QueuePushOutcome::Enqueued
    }

    /// Pops the oldest event in O(1).
    pub fn pop(&mut self) -> Option<T> {
        self.inner.pop_front()
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    pub const fn dropped_total(&self) -> u64 {
        self.dropped_total
    }

    pub const fn enqueued_total(&self) -> u64 {
        self.enqueued_total
    }

    /// True if any overflow drop has occurred (signals degraded telemetry state).
    pub const fn has_overflowed(&self) -> bool {
        self.dropped_total > 0
    }
}

/// Entry tracked inside [`BoundedProcessMap`].
#[derive(Debug, Clone)]
struct TrackedEntry<V> {
    last_seen_monotonic_ns: u64,
    value: V,
}

/// Bounded map keyed by process identifier using monotonic timestamps for TTL expiration
/// and hard-cap eviction (`SR-DOS-01`, `architecture.md`).
#[derive(Debug)]
pub struct BoundedProcessMap<K, V> {
    max_entries: usize,
    window_ns: u64,
    entries: HashMap<K, TrackedEntry<V>>,
    evicted_expired: u64,
    evicted_capacity: u64,
}

impl<K, V> BoundedProcessMap<K, V>
where
    K: Eq + Hash + Clone,
{
    /// Creates a bounded map with `max_entries >= 1` and monotonic TTL `window_ns`.
    pub fn new(max_entries: usize, window_ns: u64) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            window_ns,
            entries: HashMap::with_capacity(cap.min(1024)),
            evicted_expired: 0,
            evicted_capacity: 0,
        }
    }

    /// Inserts or updates `key` at `now_monotonic_ns`.
    ///
    /// If full, expires stale entries first and, if still full, evicts the oldest entry
    /// while incrementing `evicted_capacity`.
    pub fn upsert(&mut self, key: K, value: V, now_monotonic_ns: u64) {
        if let Some(existing) = self.entries.get_mut(&key) {
            existing.last_seen_monotonic_ns = now_monotonic_ns;
            existing.value = value;
            return;
        }

        if self.entries.len() >= self.max_entries {
            self.purge_expired(now_monotonic_ns);
        }

        if self.entries.len() >= self.max_entries
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen_monotonic_ns)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
            self.evicted_capacity = self.evicted_capacity.saturating_add(1);
        }

        self.entries.insert(
            key,
            TrackedEntry {
                last_seen_monotonic_ns: now_monotonic_ns,
                value,
            },
        );
    }

    /// Removes entries whose `now_monotonic_ns - last_seen_monotonic_ns > window_ns`.
    pub fn purge_expired(&mut self, now_monotonic_ns: u64) -> usize {
        let before = self.entries.len();
        let window_ns = self.window_ns;
        self.entries.retain(|_, entry| {
            now_monotonic_ns.saturating_sub(entry.last_seen_monotonic_ns) <= window_ns
        });
        let removed = before.saturating_sub(self.entries.len());
        self.evicted_expired = self.evicted_expired.saturating_add(removed as u64);
        removed
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key).map(|e| &e.value)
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
    fn ring_queue_enforces_hard_cap_and_counts_drops() {
        let mut q = BoundedRingQueue::with_capacity(2);
        assert_eq!(q.try_push(10), QueuePushOutcome::Enqueued);
        assert_eq!(q.try_push(20), QueuePushOutcome::Enqueued);
        assert_eq!(
            q.try_push(30),
            QueuePushOutcome::DroppedOverflow { total_dropped: 1 }
        );
        assert_eq!(q.len(), 2);
        assert!(q.has_overflowed());
        assert_eq!(q.pop(), Some(10));
        assert_eq!(q.pop(), Some(20));
        assert_eq!(q.pop(), None);
    }

    #[test]
    fn process_map_never_exceeds_capacity_and_expires_monotonically() {
        let mut map = BoundedProcessMap::new(3, 1_000);
        map.upsert(1u32, "a", 100);
        map.upsert(2u32, "b", 200);
        map.upsert(3u32, "c", 300);
        // Triggers capacity eviction of oldest (key 1)
        map.upsert(4u32, "d", 400);
        assert_eq!(map.len(), 3);
        assert_eq!(map.evicted_capacity(), 1);
        assert!(map.get(&1).is_none());

        // Advance monotonic clock past window for keys 2 and 3
        let removed = map.purge_expired(1_350);
        assert_eq!(removed, 2);
        assert_eq!(map.len(), 1);
        assert_eq!(map.get(&4), Some(&"d"));
    }
}
