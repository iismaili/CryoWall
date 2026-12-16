// SPDX-License-Identifier: Dual MIT/GPL
/*
 * CyroWall Phase 08 — Minimal Optional CO-RE eBPF Telemetry Program
 * (`ADR-001`, `ADR-002`, `ADR-009`, `ADR-012`).
 *
 * Strictly telemetry-only:
 * - Never sends signals (`bpf_send_signal` is NOT used).
 * - Never reads file contents or user read/write data buffers.
 * - Never copies raw command lines or network packet payloads.
 * - Never implements policy or risk-scoring thresholds in kernel space.
 * - Tracks every ring-buffer allocation failure in `drop_count` (never hidden).
 *
 * Hooks (tracepoints only — no unstable kprobes):
 * - Required baseline: `tp/sched/sched_process_fork`, `tp/sched/sched_process_exec`,
 *   `tp/sched/sched_process_exit`.
 * - Optional supplemental (gated via `filter_cfg.enable_flags`):
 *   `tp/syscalls/sys_enter_renameat2`, `tp/syscalls/sys_enter_openat2`,
 *   `tp/syscalls/sys_enter_connect` (opt-in per ADR-012, metadata hash/port only).
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "cyrowall_abi.h"

/* Required by ADR-009 and verified at runtime before load. */
char LICENSE[] SEC("license") = "Dual MIT/GPL";

/* Linux open(2) write-intent flags (standard UAPI constants). */
#ifndef O_WRONLY
#define O_WRONLY 00000001U
#endif
#ifndef O_RDWR
#define O_RDWR 00000002U
#endif
#ifndef O_CREAT
#define O_CREAT 00000100U
#endif
#ifndef O_TRUNC
#define O_TRUNC 00001000U
#endif

#define CYROWALL_OPEN_WRITE_MASK (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)

/* Address families for optional metadata-only connect telemetry (`ADR-012`). */
#ifndef AF_INET
#define AF_INET 2U
#endif
#ifndef AF_INET6
#define AF_INET6 10U
#endif

/* Bounded FNV-1a 64-bit hash constants (small verifier-safe bounded loops). */
#define FNV1A_OFFSET_BASIS 14695981039346656037ULL
#define FNV1A_PRIME        1099511628211ULL

/* Bounded BPF ring buffer (userspace may resize power-of-two 256 KiB..=4 MiB before load). */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, CYROWALL_EBPF_DEFAULT_RINGBUF_BYTES);
} events SEC(".maps");

/* Per-CPU lost-event counter (`SR-FAIL-04`: never hide dropped events). */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drop_count SEC(".maps");

/* Per-CPU kernel-filtered event counter (volume-reduction observability). */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} filtered_count SEC(".maps");

/* Single-entry volume filter configuration map populated by userspace before attach. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct cyrowall_bpf_filter_cfg);
} filter_cfg SEC(".maps");

static __always_inline void inc_percpu_counter(void *map) {
    __u32 zero = 0;
    __u64 *cnt = bpf_map_lookup_elem(map, &zero);
    if (cnt) {
        (*cnt)++;
    }
}

static __always_inline struct cyrowall_bpf_filter_cfg *load_filter_cfg(void) {
    __u32 zero = 0;
    return bpf_map_lookup_elem(&filter_cfg, &zero);
}

static __always_inline __u32 read_current_pid_ns_inum(struct task_struct *task) {
    if (!task) {
        return 0;
    }
    return BPF_CORE_READ(task, nsproxy, pid_ns_for_children, ns.inum);
}

static __always_inline __u32 read_parent_tgid(struct task_struct *task) {
    if (!task) {
        return 0;
    }
    return BPF_CORE_READ(task, real_parent, tgid);
}

/*
 * Kernel-side volume filter: cgroup ID, PID namespace, and self-TGID exclusion.
 * Returns 1 if the event should be suppressed (counted in `filtered_count`), 0 to emit.
 */
static __always_inline int should_filter_out(
    const struct cyrowall_bpf_filter_cfg *cfg,
    __u32 tgid,
    __u64 cgroup_id,
    __u32 pid_ns_inum
) {
    if (!cfg) {
        return 0;
    }
    if (cfg->exclude_self_tgid != 0 && tgid == cfg->exclude_self_tgid) {
        return 1;
    }
    if (cfg->filter_pid_ns_inum != 0 && pid_ns_inum != cfg->filter_pid_ns_inum) {
        return 1;
    }

    __u32 count = cfg->cgroup_filter_count;
    if (count > 0) {
        if (count > CYROWALL_EBPF_MAX_CGROUP_FILTERS) {
            count = CYROWALL_EBPF_MAX_CGROUP_FILTERS;
        }
        int matched = 0;
#pragma unroll
        for (__u32 i = 0; i < CYROWALL_EBPF_MAX_CGROUP_FILTERS; i++) {
            if (i < count && cfg->cgroup_ids[i] == cgroup_id) {
                matched = 1;
            }
        }
        int is_exclude = (cfg->enable_flags & CYROWALL_EBPF_CFG_EXCLUDE_CGROUPS) != 0;
        if (is_exclude && matched) {
            return 1;
        }
        if (!is_exclude && !matched) {
            return 1;
        }
    }
    return 0;
}

/*
 * Optional bounded path-prefix volume filter (up to 15 bytes, verifier-bounded unrolled loop).
 * Returns 1 if the prefix filter is enabled and `hint` matches, 0 if disabled, -1 on mismatch.
 */
static __always_inline int check_path_prefix(
    const struct cyrowall_bpf_filter_cfg *cfg,
    const __u8 hint[CYROWALL_EBPF_PATH_HINT_LEN]
) {
    if (!cfg || cfg->path_prefix_len == 0) {
        return 0;
    }
    __u32 plen = cfg->path_prefix_len;
    if (plen > (CYROWALL_EBPF_PATH_HINT_LEN - 1)) {
        plen = CYROWALL_EBPF_PATH_HINT_LEN - 1;
    }
#pragma unroll
    for (__u32 i = 0; i < (CYROWALL_EBPF_PATH_HINT_LEN - 1); i++) {
        if (i < plen && hint[i] != cfg->path_prefix[i]) {
            return -1;
        }
    }
    return 1;
}

static __always_inline __u64 fnv1a_hash_bytes(const __u8 *buf, __u32 len) {
    __u64 hash = FNV1A_OFFSET_BASIS;
    if (len > 32) {
        len = 32;
    }
#pragma unroll
    for (__u32 i = 0; i < 32; i++) {
        if (i < len) {
            hash ^= (__u64)buf[i];
            hash *= FNV1A_PRIME;
        }
    }
    return hash;
}

static __always_inline void emit_record(
    __u16 kind,
    __u32 flags,
    __u64 aux_u64_a,
    __u32 aux_u32_a,
    __u32 aux_u32_b,
    const __u8 *path_hint_opt
) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)pid_tgid;
    __u32 tgid = (__u32)(pid_tgid >> 32);
    __u64 cgroup_id = bpf_get_current_cgroup_id();
    __u32 pid_ns_inum = read_current_pid_ns_inum(task);

    struct cyrowall_bpf_filter_cfg *cfg = load_filter_cfg();
    if (should_filter_out(cfg, tgid, cgroup_id, pid_ns_inum)) {
        inc_percpu_counter(&filtered_count);
        return;
    }

    __u8 local_hint[CYROWALL_EBPF_PATH_HINT_LEN] = {};
    if (path_hint_opt) {
        __builtin_memcpy(local_hint, path_hint_opt, CYROWALL_EBPF_PATH_HINT_LEN);
        int pmatch = check_path_prefix(cfg, local_hint);
        if (pmatch < 0) {
            inc_percpu_counter(&filtered_count);
            return;
        }
        if (pmatch > 0) {
            flags |= CYROWALL_EBPF_FLAG_PATH_PREFIX_MATCHED;
        }
    }

    struct cyrowall_ebpf_event_v1 *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        inc_percpu_counter(&drop_count);
        return;
    }

    __u64 uid_gid = bpf_get_current_uid_gid();
    e->abi_version = CYROWALL_EBPF_ABI_VERSION;
    e->kind = kind;
    e->flags = flags;
    e->ts_ns = bpf_ktime_get_ns();
    e->pid = pid;
    e->tgid = tgid;
    e->ppid = read_parent_tgid(task);
    e->uid = (__u32)uid_gid;
    e->gid = (__u32)(uid_gid >> 32);
    e->pid_ns_inum = pid_ns_inum;
    e->cgroup_id = cgroup_id;
    e->aux_u64_a = aux_u64_a;
    e->aux_u32_a = aux_u32_a;
    e->aux_u32_b = aux_u32_b;
    __builtin_memset(e->comm, 0, sizeof(e->comm));
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    __builtin_memcpy(e->path_hint, local_hint, sizeof(e->path_hint));

    bpf_ringbuf_submit(e, 0);
}

/* 1. Process fork: captures parent -> child lineage before short-lived exits. */
SEC("tp/sched/sched_process_fork")
int handle_sched_process_fork(struct trace_event_raw_sched_process_fork *ctx) {
    __u32 child_pid = (__u32)BPF_CORE_READ(ctx, child_pid);
    emit_record(CYROWALL_EBPF_KIND_PROCESS_FORK, 0, 0, child_pid, 0, NULL);
    return 0;
}

/*
 * 2. Process exec: captures exec lifecycle and optional fixed-size argv length/hash
 * (ADR-012: NEVER copies raw command-line bytes to ring buffer).
 */
SEC("tp/sched/sched_process_exec")
int handle_sched_process_exec(struct trace_event_raw_sched_process_exec *ctx) {
    struct cyrowall_bpf_filter_cfg *cfg = load_filter_cfg();
    __u32 flags = 0;
    __u64 argv_hash = 0;
    __u32 argv_len = 0;
    __u32 argv_count = 0;

    if (cfg && (cfg->enable_flags & CYROWALL_EBPF_CFG_ENABLE_EXEC_ARGV)) {
        struct task_struct *task = (struct task_struct *)bpf_get_current_task();
        unsigned long arg_start = BPF_CORE_READ(task, mm, arg_start);
        unsigned long arg_end = BPF_CORE_READ(task, mm, arg_end);
        if (arg_start != 0 && arg_end > arg_start) {
            unsigned long total = arg_end - arg_start;
            argv_len = total > 65535UL ? 65535U : (__u32)total;
            __u8 sample[32] = {};
            __u32 read_len = argv_len < sizeof(sample) ? argv_len : sizeof(sample);
            if (read_len > 0 && read_len <= sizeof(sample) &&
                bpf_probe_read_user(sample, read_len, (const void *)arg_start) == 0) {
                argv_hash = fnv1a_hash_bytes(sample, read_len);
                /* Count NUL-delimited tokens observed within the bounded 32-byte prefix. */
                argv_count = 1;
#pragma unroll
                for (__u32 i = 0; i < 31; i++) {
                    if (i < read_len && sample[i] == 0 && (i + 1) < read_len && sample[i + 1] != 0) {
                        argv_count++;
                    }
                }
                flags |= CYROWALL_EBPF_FLAG_ARGV_SUMMARY_PRESENT;
                if (argv_len > sizeof(sample)) {
                    flags |= CYROWALL_EBPF_FLAG_HINT_TRUNCATED;
                }
            }
        }
    }

    emit_record(CYROWALL_EBPF_KIND_PROCESS_EXEC, flags, argv_hash, argv_len, argv_count, NULL);
    return 0;
}

/* 3. Process exit: closes short-lived process context window cleanly. */
SEC("tp/sched/sched_process_exit")
int handle_sched_process_exit(struct trace_event_raw_sched_process_template *ctx) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u64 exit_code = (__u64)(__u32)BPF_CORE_READ(task, exit_code);
    emit_record(CYROWALL_EBPF_KIND_PROCESS_EXIT, 0, exit_code, 0, 0, NULL);
    return 0;
}

/* 4. Optional rename syscall context (`sys_enter_renameat2`). */
SEC("tp/syscalls/sys_enter_renameat2")
int handle_sys_enter_renameat2(struct trace_event_raw_sys_enter *ctx) {
    struct cyrowall_bpf_filter_cfg *cfg = load_filter_cfg();
    if (cfg && !(cfg->enable_flags & CYROWALL_EBPF_CFG_ENABLE_RENAME)) {
        return 0;
    }

    /* args[3] = newname user pointer, args[4] = flags */
    const char *newname = (const char *)BPF_CORE_READ(ctx, args[3]);
    __u32 rename_flags = (__u32)BPF_CORE_READ(ctx, args[4]);
    __u8 hint[CYROWALL_EBPF_PATH_HINT_LEN] = {};
    if (newname) {
        bpf_probe_read_user_str(hint, sizeof(hint), newname);
    }
    emit_record(CYROWALL_EBPF_KIND_FILE_RENAME, 0, 0, 0, rename_flags, hint);
    return 0;
}

/* 5. Optional write-intent file open context (`sys_enter_openat2`, zero file contents). */
SEC("tp/syscalls/sys_enter_openat2")
int handle_sys_enter_openat2(struct trace_event_raw_sys_enter *ctx) {
    struct cyrowall_bpf_filter_cfg *cfg = load_filter_cfg();
    if (!cfg || !(cfg->enable_flags & CYROWALL_EBPF_CFG_ENABLE_OPEN_WRITE)) {
        return 0;
    }

    /* args[1] = filename user ptr, args[2] = struct open_how __user * */
    const char *filename = (const char *)BPF_CORE_READ(ctx, args[1]);
    const struct open_how *how_ptr = (const struct open_how *)BPF_CORE_READ(ctx, args[2]);
    __u64 open_flags = 0;
    if (how_ptr) {
        bpf_probe_read_user(&open_flags, sizeof(open_flags), &how_ptr->flags);
    }
    /* Volume reduction: ignore read-only opens in kernel space. */
    if ((open_flags & CYROWALL_OPEN_WRITE_MASK) == 0) {
        inc_percpu_counter(&filtered_count);
        return 0;
    }

    __u8 hint[CYROWALL_EBPF_PATH_HINT_LEN] = {};
    if (filename) {
        bpf_probe_read_user_str(hint, sizeof(hint), filename);
    }
    emit_record(
        CYROWALL_EBPF_KIND_FILE_OPEN,
        CYROWALL_EBPF_FLAG_WRITE_INTENT,
        open_flags,
        0,
        0,
        hint
    );
    return 0;
}

/*
 * 6. Optional opt-in network connect metadata (`sys_enter_connect`, ADR-012).
 * Default OFF. Records ONLY sa_family, destination port, and a 64-bit hash of the
 * destination IP address — NEVER raw packets, hostnames, or payloads.
 */
SEC("tp/syscalls/sys_enter_connect")
int handle_sys_enter_connect(struct trace_event_raw_sys_enter *ctx) {
    struct cyrowall_bpf_filter_cfg *cfg = load_filter_cfg();
    if (!cfg || !(cfg->enable_flags & CYROWALL_EBPF_CFG_ENABLE_NET_CONNECT)) {
        return 0;
    }

    const void *uservaddr = (const void *)BPF_CORE_READ(ctx, args[1]);
    __u32 addrlen = (__u32)BPF_CORE_READ(ctx, args[2]);
    if (!uservaddr || addrlen < 2) {
        return 0;
    }

    __u16 family = 0;
    if (bpf_probe_read_user(&family, sizeof(family), uservaddr) != 0) {
        return 0;
    }

    __u32 dst_port = 0;
    __u64 dst_ip_hash = 0;

    if (family == AF_INET && addrlen >= 8) {
        __u8 sin[8] = {};
        if (bpf_probe_read_user(sin, sizeof(sin), uservaddr) == 0) {
            dst_port = ((__u32)sin[2] << 8) | (__u32)sin[3];
            dst_ip_hash = fnv1a_hash_bytes(&sin[4], 4);
        }
    } else if (family == AF_INET6 && addrlen >= 24) {
        __u8 sin6[24] = {};
        if (bpf_probe_read_user(sin6, sizeof(sin6), uservaddr) == 0) {
            dst_port = ((__u32)sin6[2] << 8) | (__u32)sin6[3];
            dst_ip_hash = fnv1a_hash_bytes(&sin6[8], 16);
        }
    } else {
        /* Ignore AF_UNIX/AF_NETLINK noise to reduce kernel event volume. */
        inc_percpu_counter(&filtered_count);
        return 0;
    }

    emit_record(
        CYROWALL_EBPF_KIND_NET_CONNECT,
        CYROWALL_EBPF_FLAG_NET_CONNECT_PRESENT,
        dst_ip_hash,
        (__u32)family,
        dst_port,
        NULL
    );
    return 0;
}
