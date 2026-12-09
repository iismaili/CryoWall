/*
 * KORU Phase 02 PoC: Unprivileged fanotify capabilities, blind spots,
 * queue overflow, and hot-path latency/throughput benchmark.
 *
 * Safety: Operates ONLY inside a freshly created mkdtemp("/tmp/koru-poc-fan-XXXXXX")
 * directory on synthetic files.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static long read_vm_hwm_kib(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    char line[256];
    long val = -1;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmHWM:", 6) == 0) {
            sscanf(line + 6, "%ld", &val);
            break;
        }
    }
    fclose(f);
    return val;
}

struct drain_stats {
    uint64_t total_events;
    uint64_t modify_events;
    uint64_t close_write_events;
    uint64_t create_events;
    uint64_t delete_events;
    uint64_t moved_events;
    uint64_t overflow_events;
};

static void drain_fanotify(int fan_fd, struct drain_stats *st, int timeout_ms,
                           uint64_t *lat_buf, size_t lat_cap, size_t *lat_len) {
    struct pollfd pfd = { .fd = fan_fd, .events = POLLIN };
    alignas(8) char buf[8192];

    while (poll(&pfd, 1, timeout_ms) > 0) {
        uint64_t t0 = now_ns();
        ssize_t len = read(fan_fd, buf, sizeof(buf));
        if (len <= 0) {
            if (len < 0 && (errno == EAGAIN || errno == EINTR)) break;
            break;
        }
        const struct fanotify_event_metadata *meta =
            (const struct fanotify_event_metadata *)buf;
        size_t batch_cnt = 0;
        while (FAN_EVENT_OK(meta, len)) {
            if (meta->vers != FANOTIFY_METADATA_VERSION) break;
            st->total_events++;
            batch_cnt++;
            if (meta->mask & FAN_Q_OVERFLOW) st->overflow_events++;
            if (meta->mask & FAN_MODIFY) st->modify_events++;
            if (meta->mask & FAN_CLOSE_WRITE) st->close_write_events++;
            if (meta->mask & FAN_CREATE) st->create_events++;
            if (meta->mask & FAN_DELETE) st->delete_events++;
            if (meta->mask & (FAN_MOVED_FROM | FAN_MOVED_TO)) st->moved_events++;
            if (meta->fd >= 0) close(meta->fd);
            meta = FAN_EVENT_NEXT(meta, len);
        }
        uint64_t t1 = now_ns();
        if (lat_buf && batch_cnt > 0 && *lat_len < lat_cap) {
            lat_buf[(*lat_len)++] = (t1 - t0) / batch_cnt;
        }
        timeout_ms = 0;
    }
}

static void test_init_capabilities(void) {
    printf("=== 1. fanotify_init Unprivileged Capability Probe ===\n");
    struct { const char *name; unsigned int flags; } cases[] = {
        { "FAN_CLASS_NOTIF", FAN_CLASS_NOTIF | FAN_CLOEXEC },
        { "FAN_CLASS_NOTIF|FAN_REPORT_DFID_NAME",
          FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_REPORT_DFID_NAME },
        { "FAN_CLASS_NOTIF|FAN_REPORT_DFID_NAME|FAN_REPORT_PIDFD",
          FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_REPORT_DFID_NAME | FAN_REPORT_PIDFD },
        { "FAN_CLASS_CONTENT (for FAN_OPEN_PERM)", FAN_CLASS_CONTENT | FAN_CLOEXEC },
    };
    for (size_t i = 0; i < sizeof(cases)/sizeof(cases[0]); i++) {
        int fd = fanotify_init(cases[i].flags, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            printf("  %-56s : OK\n", cases[i].name);
            close(fd);
        } else {
            printf("  %-56s : ERR %d (%s)\n", cases[i].name, errno, strerror(errno));
        }
    }
}

static void test_marks_and_blindspots(const char *root) {
    printf("\n=== 2. Marks, Ignore Mask & Blind-Spot Empirical Tests ===\n");
    char watched[PATH_MAX], ignored_dir[PATH_MAX], outside[PATH_MAX];
    snprintf(watched, sizeof(watched), "%s/watched", root);
    snprintf(ignored_dir, sizeof(ignored_dir), "%s/watched/ignored_sub", root);
    snprintf(outside, sizeof(outside), "%s/outside", root);
    mkdir(watched, 0700);
    mkdir(ignored_dir, 0700);
    mkdir(outside, 0700);

    int fan_fd = fanotify_init(
        FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_DFID_NAME,
        O_RDONLY | O_CLOEXEC);
    if (fan_fd < 0) {
        perror("fanotify_init");
        return;
    }

    uint64_t mask = FAN_CREATE | FAN_DELETE | FAN_MODIFY | FAN_CLOSE_WRITE |
                    FAN_MOVED_FROM | FAN_MOVED_TO | FAN_ONDIR | FAN_EVENT_ON_CHILD;
    int rc_inode = fanotify_mark(fan_fd, FAN_MARK_ADD, mask, AT_FDCWD, watched);
    printf("  FAN_MARK_INODE (dir)    : %s\n", rc_inode == 0 ? "OK" : strerror(errno));

    int rc_mnt = fanotify_mark(fan_fd, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_CLOSE_WRITE, AT_FDCWD, watched);
    printf("  FAN_MARK_MOUNT          : %s (errno=%d)\n",
           rc_mnt == 0 ? "OK" : strerror(errno), rc_mnt == 0 ? 0 : errno);

    int rc_fs = fanotify_mark(fan_fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_CLOSE_WRITE, AT_FDCWD, watched);
    printf("  FAN_MARK_FILESYSTEM     : %s (errno=%d)\n",
           rc_fs == 0 ? "OK" : strerror(errno), rc_fs == 0 ? 0 : errno);

    /* Test FAN_MARK_IGNORE_SURV on ignored_dir */
    int rc_ign = fanotify_mark(fan_fd, FAN_MARK_ADD | FAN_MARK_IGNORE_SURV,
                               FAN_MODIFY | FAN_CLOSE_WRITE | FAN_CREATE | FAN_EVENT_ON_CHILD,
                               AT_FDCWD, ignored_dir);
    printf("  FAN_MARK_IGNORE_SURV    : %s (errno=%d)\n",
           rc_ign == 0 ? "OK" : strerror(errno), rc_ign == 0 ? 0 : errno);

    struct drain_stats st = {0};
    drain_fanotify(fan_fd, &st, 10, NULL, 0, NULL);

    /* 2a. Multi-write granularity: 100 write() calls + 1 close() */
    char f1[PATH_MAX];
    snprintf(f1, sizeof(f1), "%.*s/multiwrite.bin", 2000, watched);
    int fd = open(f1, O_CREAT | O_RDWR | O_TRUNC, 0600);
    const char b[16] = {'0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'};
    for (int i = 0; i < 100; i++) {
        if (write(fd, b, sizeof(b)) < 0) break;
    }
    close(fd);
    memset(&st, 0, sizeof(st));
    drain_fanotify(fan_fd, &st, 50, NULL, 0, NULL);
    printf("  100x write()+1 close    : total=%llu create=%llu modify=%llu close_write=%llu (coalesced!)\n",
           (unsigned long long)st.total_events,
           (unsigned long long)st.create_events,
           (unsigned long long)st.modify_events,
           (unsigned long long)st.close_write_events);

    /* 2b. mmap(MAP_SHARED) write blind spot */
    char f2[PATH_MAX];
    snprintf(f2, sizeof(f2), "%.*s/mmap_test.bin", 2000, watched);
    fd = open(f2, O_CREAT | O_RDWR | O_TRUNC, 0600);
    char init_buf[4096];
    memset(init_buf, 'A', sizeof(init_buf));
    if (write(fd, init_buf, sizeof(init_buf)) < 0) perror("write");
    close(fd);
    memset(&st, 0, sizeof(st));
    drain_fanotify(fan_fd, &st, 50, NULL, 0, NULL); /* clear setup events */

    fd = open(f2, O_RDWR);
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p != MAP_FAILED) {
        memset(p, 'Z', 4096);
        msync(p, 4096, MS_SYNC);
        munmap(p, 4096);
    }
    close(fd);
    memset(&st, 0, sizeof(st));
    drain_fanotify(fan_fd, &st, 50, NULL, 0, NULL);
    printf("  mmap(MAP_SHARED)+msync  : total=%llu modify=%llu close_write=%llu (blindspot: modify==0!)\n",
           (unsigned long long)st.total_events,
           (unsigned long long)st.modify_events,
           (unsigned long long)st.close_write_events);

    /* 2c. Hardlink modification from outside watched directory */
    char f3_in[PATH_MAX], f3_out[PATH_MAX];
    snprintf(f3_in, sizeof(f3_in), "%.*s/hardlink_target.txt", 2000, watched);
    snprintf(f3_out, sizeof(f3_out), "%.*s/hardlink_alias.txt", 2000, outside);
    fd = open(f3_in, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (write(fd, "orig", 4) < 0) perror("write");
    close(fd);
    if (link(f3_in, f3_out) != 0) perror("link");
    memset(&st, 0, sizeof(st));
    drain_fanotify(fan_fd, &st, 50, NULL, 0, NULL);

    fd = open(f3_out, O_RDWR | O_APPEND);
    if (write(fd, "_mutated_via_outside_hardlink", 29) < 0) perror("write");
    close(fd);
    memset(&st, 0, sizeof(st));
    drain_fanotify(fan_fd, &st, 50, NULL, 0, NULL);
    printf("  outside hardlink write  : total=%llu modify=%llu close_write=%llu (dir-mark misses!)\n",
           (unsigned long long)st.total_events,
           (unsigned long long)st.modify_events,
           (unsigned long long)st.close_write_events);

    /* 2d. Subdirectory (non-recursive) mark check */
    char sub[PATH_MAX], f4[PATH_MAX];
    snprintf(sub, sizeof(sub), "%.*s/nested_sub", 2000, watched);
    mkdir(sub, 0700);
    memset(&st, 0, sizeof(st));
    drain_fanotify(fan_fd, &st, 20, NULL, 0, NULL);
    snprintf(f4, sizeof(f4), "%.*s/deep.txt", 2000, sub);
    fd = open(f4, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (write(fd, "deep", 4) < 0) perror("write");
    close(fd);
    memset(&st, 0, sizeof(st));
    drain_fanotify(fan_fd, &st, 50, NULL, 0, NULL);
    printf("  nested subdir write     : total=%llu modify=%llu close_write=%llu (inode mark non-recursive if 0)\n",
           (unsigned long long)st.total_events,
           (unsigned long long)st.modify_events,
           (unsigned long long)st.close_write_events);

    close(fan_fd);
}

static void test_queue_overflow(const char *root) {
    printf("\n=== 3. Queue Overflow (FAN_Q_OVERFLOW) Test ===\n");
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/overflow_dir", root);
    mkdir(dir, 0700);

    int fan_fd = fanotify_init(
        FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_DFID_NAME,
        O_RDONLY | O_CLOEXEC);
    if (fan_fd < 0) {
        perror("fanotify_init");
        return;
    }
    if (fanotify_mark(fan_fd, FAN_MARK_ADD,
                      FAN_CREATE | FAN_CLOSE_WRITE | FAN_DELETE | FAN_EVENT_ON_CHILD,
                      AT_FDCWD, dir) != 0) {
        perror("fanotify_mark");
        close(fan_fd);
        return;
    }

    /* Default fanotify max_queued_events is 16384; create 20000 distinct files (>16384 even with per-inode coalescing) without reading */
    const int nfiles = 20000;
    char path[PATH_MAX];
    for (int i = 0; i < nfiles; i++) {
        snprintf(path, sizeof(path), "%.*s/f_%05d.tmp", 2000, dir, i);
        int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (fd >= 0) {
            if (write(fd, "x", 1) < 0) {}
            close(fd);
        }
        unlink(path);
    }

    struct drain_stats st = {0};
    drain_fanotify(fan_fd, &st, 50, NULL, 0, NULL);
    printf("  generated ~%d events without reading -> read=%llu overflow_events=%llu\n",
           nfiles * 3,
           (unsigned long long)st.total_events,
           (unsigned long long)st.overflow_events);
    close(fan_fd);
}

static void run_benchmark(const char *root) {
    printf("\n=== 4. Unprivileged fanotify Hot-Path Benchmark (1 warmup + 5 runs) ===\n");
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/bench_dir", root);
    mkdir(dir, 0700);

    int fan_fd = fanotify_init(
        FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_DFID_NAME,
        O_RDONLY | O_CLOEXEC);
    if (fan_fd < 0) {
        perror("fanotify_init");
        return;
    }
    if (fanotify_mark(fan_fd, FAN_MARK_ADD,
                      FAN_CREATE | FAN_CLOSE_WRITE | FAN_DELETE | FAN_EVENT_ON_CHILD,
                      AT_FDCWD, dir) != 0) {
        perror("fanotify_mark");
        close(fan_fd);
        return;
    }

    const int ops_per_run = 2000; /* 2000 files * 3 events = 6000 events/run */
    uint64_t *lats = calloc(ops_per_run * 4, sizeof(uint64_t));
    char path[PATH_MAX];

    for (int run = 0; run <= 5; run++) {
        struct drain_stats st = {0};
        size_t lat_len = 0;
        struct rusage ru0, ru1;
        getrusage(RUSAGE_SELF, &ru0);
        uint64_t t0 = now_ns();

        for (int i = 0; i < ops_per_run; i++) {
            snprintf(path, sizeof(path), "%.*s/b_%d_%04d.dat", 2000, dir, run, i);
            int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
            if (fd >= 0) {
                if (write(fd, "koru-bench-payload", 18) < 0) {}
                close(fd);
            }
            unlink(path);
            if ((i & 31) == 31) {
                drain_fanotify(fan_fd, &st, 0, lats, ops_per_run * 4, &lat_len);
            }
        }
        drain_fanotify(fan_fd, &st, 50, lats, ops_per_run * 4, &lat_len);
        uint64_t t1 = now_ns();
        getrusage(RUSAGE_SELF, &ru1);

        if (run == 0) {
            printf("  warmup: events=%llu overflow=%llu (discarded)\n",
                   (unsigned long long)st.total_events,
                   (unsigned long long)st.overflow_events);
            continue;
        }

        qsort(lats, lat_len, sizeof(uint64_t), cmp_u64);
        double sec = (double)(t1 - t0) / 1e9;
        double eps = st.total_events / sec;
        uint64_t p50 = lat_len ? lats[(size_t)(lat_len * 0.50)] : 0;
        uint64_t p95 = lat_len ? lats[(size_t)(lat_len * 0.95)] : 0;
        uint64_t p99 = lat_len ? lats[(size_t)(lat_len * 0.99)] : 0;
        double cpu_s = (ru1.ru_utime.tv_sec - ru0.ru_utime.tv_sec) +
                       (ru1.ru_utime.tv_usec - ru0.ru_utime.tv_usec) / 1e6 +
                       (ru1.ru_stime.tv_sec - ru0.ru_stime.tv_sec) +
                       (ru1.ru_stime.tv_usec - ru0.ru_stime.tv_usec) / 1e6;
        double cpu_pct = (cpu_s / sec) * 100.0;
        long hwm = read_vm_hwm_kib();
        printf("  run %d: events=%llu eps=%.0f p50=%llu ns p95=%llu ns p99=%llu ns cpu=%.1f%% rss_hwm=%ld KiB overflow=%llu\n",
               run, (unsigned long long)st.total_events, eps,
               (unsigned long long)p50, (unsigned long long)p95, (unsigned long long)p99,
               cpu_pct, hwm, (unsigned long long)st.overflow_events);
    }

    free(lats);
    close(fan_fd);
}

int main(void) {
    char tmpl[] = "/tmp/koru-poc-fan-XXXXXX";
    char *root = mkdtemp(tmpl);
    if (!root) {
        perror("mkdtemp");
        return 1;
    }
    printf("Sandbox root: %s\n", root);
    test_init_capabilities();
    test_marks_and_blindspots(root);
    test_queue_overflow(root);
    run_benchmark(root);

    /* Cleanup synthetic root */
    char cmd[PATH_MAX + 32];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", root);
    if (system(cmd) != 0) {}
    return 0;
}
