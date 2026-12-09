// SPDX-License-Identifier: Dual MIT/GPL
/*
 * KORU Phase 02 VM PoC: Minimal CO-RE eBPF telemetry program (telemetry-only!).
 * Hooks: sched_process_exec, sched_process_exit, sys_enter_renameat2.
 * Emits bounded fixed-size metadata to BPF ringbuf; tracks dropped events explicitly.
 * Never sends signals or reads file contents/entropy.
 *
 * Build on Fedora VM (with kernel BTF):
 *   bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c poc_ebpf_core.bpf.c -o poc_ebpf_core.bpf.o
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

enum koru_evt_kind {
    KORU_EVT_EXEC = 1,
    KORU_EVT_EXIT = 2,
    KORU_EVT_RENAME = 3,
};

struct koru_bpf_event {
    __u64 ts_ns;
    __u32 pid;
    __u32 tgid;
    __u32 uid;
    __u32 kind;
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20); /* 1 MiB bounded ringbuf */
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drop_count SEC(".maps");

static __always_inline void emit_event(__u32 kind) {
    struct koru_bpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        __u32 zero = 0;
        __u64 *cnt = bpf_map_lookup_elem(&drop_count, &zero);
        if (cnt) (*cnt)++;
        return;
    }
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->ts_ns = bpf_ktime_get_ns();
    e->pid = (__u32)pid_tgid;
    e->tgid = (__u32)(pid_tgid >> 32);
    e->uid = (__u32)bpf_get_current_uid_gid();
    e->kind = kind;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
}

SEC("tp/sched/sched_process_exec")
int handle_exec(void *ctx) {
    emit_event(KORU_EVT_EXEC);
    return 0;
}

SEC("tp/sched/sched_process_exit")
int handle_exit(void *ctx) {
    emit_event(KORU_EVT_EXIT);
    return 0;
}

SEC("tp/syscalls/sys_enter_renameat2")
int handle_rename(void *ctx) {
    emit_event(KORU_EVT_RENAME);
    return 0;
}
