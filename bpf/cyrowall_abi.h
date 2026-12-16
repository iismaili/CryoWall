// SPDX-License-Identifier: Dual MIT/GPL
/*
 * CyroWall Phase 08 — Versioned, fixed-size eBPF <-> Userspace ABI (`ADR-001`, `ADR-002`, `ADR-009`, `ADR-012`).
 *
 * Security & privacy invariants:
 * - Strictly telemetry-only metadata. Zero file contents, zero user I/O buffers,
 *   zero raw command-line strings, and zero network payloads cross this boundary.
 * - Fixed 96-byte naturally aligned record (`CYROWALL_EBPF_ABI_VERSION = 1`).
 * - Must stay byte-for-byte identical to `crates/cyrowall-core/src/ebpf/abi.rs::RawEbpfRecordV1`.
 */
#ifndef CYROWALL_EBPF_ABI_H
#define CYROWALL_EBPF_ABI_H

#define CYROWALL_EBPF_ABI_VERSION 1U
#define CYROWALL_EBPF_RECORD_SIZE 96U
#define CYROWALL_EBPF_COMM_LEN 16U
#define CYROWALL_EBPF_PATH_HINT_LEN 16U
#define CYROWALL_EBPF_MAX_CGROUP_FILTERS 8U
#define CYROWALL_EBPF_DEFAULT_RINGBUF_BYTES (1U << 20) /* 1 MiB */

/* Normalized eBPF telemetry event kinds (telemetry-only; zero enforcement). */
enum cyrowall_ebpf_event_kind {
    CYROWALL_EBPF_KIND_PROCESS_FORK   = 1,
    CYROWALL_EBPF_KIND_PROCESS_EXEC   = 2,
    CYROWALL_EBPF_KIND_PROCESS_EXIT   = 3,
    CYROWALL_EBPF_KIND_FILE_RENAME    = 4,
    CYROWALL_EBPF_KIND_FILE_OPEN      = 5,
    CYROWALL_EBPF_KIND_NET_CONNECT    = 6,
};

/* Event flags bitmask (`struct cyrowall_ebpf_event_v1.flags`). */
#define CYROWALL_EBPF_FLAG_ARGV_SUMMARY_PRESENT (1U << 0)
#define CYROWALL_EBPF_FLAG_NET_CONNECT_PRESENT  (1U << 1)
#define CYROWALL_EBPF_FLAG_WRITE_INTENT         (1U << 2)
#define CYROWALL_EBPF_FLAG_PATH_PREFIX_MATCHED  (1U << 3)
#define CYROWALL_EBPF_FLAG_HINT_TRUNCATED       (1U << 4)

/* Hook/feature enable bitmask inside `struct cyrowall_bpf_filter_cfg.enable_flags`. */
#define CYROWALL_EBPF_CFG_ENABLE_RENAME        (1U << 0)
#define CYROWALL_EBPF_CFG_ENABLE_OPEN_WRITE    (1U << 1)
#define CYROWALL_EBPF_CFG_ENABLE_EXEC_ARGV     (1U << 2) /* opt-in per ADR-012; length+hash only */
#define CYROWALL_EBPF_CFG_ENABLE_NET_CONNECT   (1U << 3) /* opt-in per ADR-012; family+port+hash only */
#define CYROWALL_EBPF_CFG_EXCLUDE_CGROUPS      (1U << 4) /* 1 = exclude list, 0 = include list when count > 0 */

/*
 * Fixed-size 96-byte versioned ring-buffer event record.
 * Layout (little-endian, 8-byte aligned, zero implicit padding):
 *   offset  0: u16 abi_version
 *   offset  2: u16 kind
 *   offset  4: u32 flags
 *   offset  8: u64 ts_ns        (monotonic ktime_get_ns)
 *   offset 16: u32 pid          (kernel thread ID / tid)
 *   offset 20: u32 tgid         (host process PID)
 *   offset 24: u32 ppid         (parent host TGID)
 *   offset 28: u32 uid
 *   offset 32: u32 gid
 *   offset 36: u32 pid_ns_inum  (PID namespace inode for container/Flatpak awareness)
 *   offset 40: u64 cgroup_id    (cgroup v2 ID for group correlation)
 *   offset 48: u64 aux_u64_a    (exec: argv_hash_64; exit: exit_code; open: flags; connect: dst_ip_hash_64)
 *   offset 56: u32 aux_u32_a    (fork: child_tgid; exec: argv_total_len; connect: sa_family)
 *   offset 60: u32 aux_u32_b    (exec: argv_count; rename: flags; connect: dst_port)
 *   offset 64: u8  comm[16]     (untrusted TASK_COMM_LEN; never used alone for attribution)
 *   offset 80: u8  path_hint[16] (bounded basename/prefix hint only; never full path or contents)
 */
struct cyrowall_ebpf_event_v1 {
    __u16 abi_version;
    __u16 kind;
    __u32 flags;
    __u64 ts_ns;
    __u32 pid;
    __u32 tgid;
    __u32 ppid;
    __u32 uid;
    __u32 gid;
    __u32 pid_ns_inum;
    __u64 cgroup_id;
    __u64 aux_u64_a;
    __u32 aux_u32_a;
    __u32 aux_u32_b;
    __u8  comm[CYROWALL_EBPF_COMM_LEN];
    __u8  path_hint[CYROWALL_EBPF_PATH_HINT_LEN];
};

/*
 * Kernel-side volume filter configuration (`BPF_MAP_TYPE_ARRAY`, key=0).
 * Reduces noise in kernel space ONLY; detection, scoring, allowlist policy,
 * and signaling remain strictly in user space (`ADR-001`, `ADR-012`).
 */
struct cyrowall_bpf_filter_cfg {
    __u32 abi_version;
    __u32 enable_flags;
    __u32 exclude_self_tgid;      /* CyroWall daemon TGID excluded from telemetry */
    __u32 filter_pid_ns_inum;     /* 0 = disabled; non-zero = only emit matching PID ns */
    __u32 cgroup_filter_count;    /* 0..=8 entries active in cgroup_ids[] */
    __u32 path_prefix_len;        /* 0..=15 bytes active in path_prefix[] */
    __u64 cgroup_ids[CYROWALL_EBPF_MAX_CGROUP_FILTERS];
    __u8  path_prefix[CYROWALL_EBPF_PATH_HINT_LEN];
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct cyrowall_ebpf_event_v1) == CYROWALL_EBPF_RECORD_SIZE,
               "cyrowall_ebpf_event_v1 must remain exactly 96 bytes");
#endif

#endif /* CYROWALL_EBPF_ABI_H */
