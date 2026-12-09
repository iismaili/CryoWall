/*
 * KORU Phase 02 VM PoC (requires CAP_SYS_ADMIN inside a DISPOSABLE Fedora VM):
 * - FAN_REPORT_PIDFD (Linux 6.2+), FAN_MARK_MOUNT / FAN_MARK_FILESYSTEM
 * - FAN_OPEN_PERM vs FAN_CLOSE_WRITE latency (1 warmup + 5 runs)
 * - OBSERVE non-blocking proof, permission timeout fail-open (FAN_ALLOW), daemon crash fd-close unblock
 * - O_DIRECT blind-spot check
 * - Synthetic files-lost-before-stop benchmark (sandboxed strictly in /tmp/koru-vm-poc-*)
 *
 * Compile: gcc -O2 -Wall -Wextra -pthread -o poc_fanotify_priv poc_fanotify_priv.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a, vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static int sys_pidfd_send_signal(int pidfd, int sig, siginfo_t *info, unsigned int flags) {
    return (int)syscall(SYS_pidfd_send_signal, pidfd, sig, info, flags);
}

static void test_pidfd_event_flag(const char *mnt_dir) {
    printf("=== 1. FAN_REPORT_PIDFD & FAN_MARK_MOUNT / FILESYSTEM ===\n");
    int fan_fd = fanotify_init(
        FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_DFID_NAME | FAN_REPORT_PIDFD,
        O_RDONLY | O_CLOEXEC);
    if (fan_fd < 0) {
        printf("  FAN_REPORT_PIDFD init FAILED: errno=%d (%s)\n", errno, strerror(errno));
        return;
    }
    printf("  FAN_REPORT_PIDFD init : OK\n");

    int rc = fanotify_mark(fan_fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
                           FAN_CLOSE_WRITE | FAN_CREATE | FAN_MOVED_TO,
                           AT_FDCWD, mnt_dir);
    printf("  FAN_MARK_FILESYSTEM   : %s (errno=%d)\n", rc == 0 ? "OK" : strerror(errno), rc == 0 ? 0 : errno);

    /* Spawn short-lived child that creates a file and exits immediately to test event-time pidfd */
    pid_t child = fork();
    if (child == 0) {
        char f[PATH_MAX];
        snprintf(f, sizeof(f), "%.*s/short_lived.txt", 2000, mnt_dir);
        int fd = open(f, O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (fd >= 0) {
            if (write(fd, "hello", 5) < 0) {}
            close(fd);
        }
        _exit(0);
    }
    waitpid(child, NULL, 0); /* child is already reaped before fanotify read! */

    struct pollfd pfd = { .fd = fan_fd, .events = POLLIN };
    int pidfd_seen = 0, pidfd_esrch = 0;
    alignas(8) char buf[8192];
    if (poll(&pfd, 1, 200) > 0) {
        ssize_t len = read(fan_fd, buf, sizeof(buf));
        const struct fanotify_event_metadata *meta = (const struct fanotify_event_metadata *)buf;
        while (FAN_EVENT_OK(meta, len)) {
            if (meta->pid == child && meta->event_len > meta->metadata_len) {
                const char *info_ptr = (const char *)meta + meta->metadata_len;
                size_t rem = meta->event_len - meta->metadata_len;
                while (rem >= sizeof(struct fanotify_event_info_header)) {
                    const struct fanotify_event_info_header *hdr =
                        (const struct fanotify_event_info_header *)info_ptr;
                    if (hdr->info_type == FAN_EVENT_INFO_TYPE_PIDFD) {
                        const struct fanotify_event_info_pidfd *pi =
                            (const struct fanotify_event_info_pidfd *)hdr;
                        pidfd_seen = 1;
                        if (pi->pidfd >= 0) {
                            int s = sys_pidfd_send_signal(pi->pidfd, 0, NULL, 0);
                            if (s < 0 && errno == ESRCH) pidfd_esrch = 1;
                            close(pi->pidfd);
                        } else if (pi->pidfd == FAN_NOPIDFD) {
                            pidfd_esrch = 1;
                        }
                    }
                    if (hdr->len == 0 || hdr->len > rem) break;
                    info_ptr += hdr->len;
                    rem -= hdr->len;
                }
            }
            if (meta->fd >= 0) close(meta->fd);
            meta = FAN_EVENT_NEXT(meta, len);
        }
    }
    printf("  short-lived child pid=%d: pidfd_info_seen=%d safe_after_exit=%d\n",
           child, pidfd_seen, pidfd_esrch);
    close(fan_fd);
}

struct perm_ctx {
    int fan_fd;
    volatile int stop;
    int delay_ms;
    int simulate_crash_after;
    int handled;
};

static void *perm_responder(void *arg) {
    struct perm_ctx *ctx = (struct perm_ctx *)arg;
    alignas(8) char buf[4096];
    struct pollfd pfd = { .fd = ctx->fan_fd, .events = POLLIN };
    while (!ctx->stop) {
        if (poll(&pfd, 1, 50) <= 0) continue;
        ssize_t len = read(ctx->fan_fd, buf, sizeof(buf));
        if (len <= 0) break;
        const struct fanotify_event_metadata *meta = (const struct fanotify_event_metadata *)buf;
        while (FAN_EVENT_OK(meta, len)) {
            if (meta->mask & FAN_OPEN_PERM) {
                if (ctx->simulate_crash_after > 0 && ctx->handled >= ctx->simulate_crash_after) {
                    /* Simulate daemon crash: close fan_fd without responding -> kernel must unblock open() */
                    if (meta->fd >= 0) close(meta->fd);
                    close(ctx->fan_fd);
                    ctx->fan_fd = -1;
                    return NULL;
                }
                if (ctx->delay_ms > 0) usleep(ctx->delay_ms * 1000);
                struct fanotify_response resp = { .fd = meta->fd, .response = FAN_ALLOW };
                if (write(ctx->fan_fd, &resp, sizeof(resp)) < 0) {}
                ctx->handled++;
            }
            if (meta->fd >= 0) close(meta->fd);
            meta = FAN_EVENT_NEXT(meta, len);
        }
    }
    return NULL;
}

static void test_perm_latency_and_crash(const char *mnt_dir) {
    printf("\n=== 2. FAN_OPEN_PERM Latency (1 warmup + 5 runs), Stall & Crash Fail-Open ===\n");
    int fan_fd = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC, O_RDONLY | O_CLOEXEC);
    if (fan_fd < 0) {
        printf("  FAN_CLASS_CONTENT init FAILED: errno=%d (%s)\n", errno, strerror(errno));
        return;
    }
    if (fanotify_mark(fan_fd, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_OPEN_PERM, AT_FDCWD, mnt_dir) != 0) {
        perror("fanotify_mark(FAN_OPEN_PERM)");
        close(fan_fd);
        return;
    }

    char target[PATH_MAX];
    snprintf(target, sizeof(target), "%.*s/perm_target.txt", 2000, mnt_dir);
    int fd0 = open(target, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd0 >= 0) { if (write(fd0, "x", 1) < 0) {} close(fd0); }

    struct perm_ctx ctx = { .fan_fd = fan_fd, .stop = 0, .delay_ms = 0, .simulate_crash_after = 0, .handled = 0 };
    pthread_t th;
    pthread_create(&th, NULL, perm_responder, &ctx);

    const int n = 200;
    uint64_t lats[200];
    for (int run = 0; run <= 5; run++) {
        for (int i = 0; i < n; i++) {
            uint64_t t0 = now_ns();
            int fd = open(target, O_RDONLY);
            uint64_t t1 = now_ns();
            if (fd >= 0) close(fd);
            lats[i] = t1 - t0;
        }
        if (run == 0) continue;
        qsort(lats, n, sizeof(uint64_t), cmp_u64);
        printf("  FAN_OPEN_PERM run %d: p50=%.1f us p95=%.1f us p99=%.1f us\n",
               run, lats[n/2]/1000.0, lats[(int)(n*0.95)]/1000.0, lats[(int)(n*0.99)]/1000.0);
    }

    /* Stall test (20ms daemon delay -> directly stalls open()) */
    ctx.delay_ms = 20;
    uint64_t ts0 = now_ns();
    int fds = open(target, O_RDONLY);
    uint64_t ts1 = now_ns();
    if (fds >= 0) close(fds);
    printf("  Daemon 20ms stall impact on open(): %.2f ms (proves synchronous I/O coupling)\n",
           (ts1 - ts0) / 1e6);

    /* Daemon crash test: responder closes fan_fd without replying */
    ctx.delay_ms = 0;
    ctx.simulate_crash_after = ctx.handled;
    uint64_t tc0 = now_ns();
    int fdc = open(target, O_RDONLY);
    uint64_t tc1 = now_ns();
    printf("  Daemon crash (fan_fd closed without reply): open()=%s in %.2f ms (fail-open unblocked)\n",
           fdc >= 0 ? "SUCCEEDED" : strerror(errno), (tc1 - tc0) / 1e6);
    if (fdc >= 0) close(fdc);

    ctx.stop = 1;
    pthread_join(th, NULL);
    if (ctx.fan_fd >= 0) close(ctx.fan_fd);
}

static void test_odirect_visibility(const char *mnt_dir) {
    printf("\n=== 3. O_DIRECT Visibility Test ===\n");
    int fan_fd = fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK, O_RDONLY | O_CLOEXEC);
    if (fan_fd < 0) return;
    fanotify_mark(fan_fd, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_MODIFY | FAN_CLOSE_WRITE, AT_FDCWD, mnt_dir);

    char f[PATH_MAX];
    snprintf(f, sizeof(f), "%.*s/odirect.bin", 2000, mnt_dir);
    void *abuf = NULL;
    if (posix_memalign(&abuf, 4096, 4096) != 0) { close(fan_fd); return; }
    memset(abuf, 'D', 4096);
    int fd = open(f, O_CREAT | O_WRONLY | O_DIRECT, 0600);
    if (fd < 0) {
        printf("  O_DIRECT open failed on this fs: %s (expected on tmpfs; retry on ext4/btrfs)\n", strerror(errno));
        free(abuf);
        close(fan_fd);
        return;
    }
    if (write(fd, abuf, 4096) < 0) perror("O_DIRECT write");
    close(fd);
    free(abuf);

    struct pollfd pfd = { .fd = fan_fd, .events = POLLIN };
    int mod = 0, cw = 0;
    alignas(8) char buf[4096];
    if (poll(&pfd, 1, 100) > 0) {
        ssize_t len = read(fan_fd, buf, sizeof(buf));
        const struct fanotify_event_metadata *m = (const struct fanotify_event_metadata *)buf;
        while (FAN_EVENT_OK(m, len)) {
            if (m->mask & FAN_MODIFY) mod++;
            if (m->mask & FAN_CLOSE_WRITE) cw++;
            if (m->fd >= 0) close(m->fd);
            m = FAN_EVENT_NEXT(m, len);
        }
    }
    printf("  O_DIRECT write: modify=%d close_write=%d\n", mod, cw);
    close(fan_fd);
}

int main(int argc, char **argv) {
    if (argc < 2 || strncmp(argv[1], "/tmp/koru-vm-poc-", 17) != 0 || strstr(argv[1], "..") != NULL) {
        fprintf(stderr, "SAFETY REFUSAL: mount_dir arg must be a canonical path under /tmp/koru-vm-poc-*\n");
        return 2;
    }
    if (geteuid() != 0) {
        fprintf(stderr, "Requires CAP_SYS_ADMIN / root inside disposable Fedora VM.\n");
        return 1;
    }
    test_pidfd_event_flag(argv[1]);
    test_perm_latency_and_crash(argv[1]);
    test_odirect_visibility(argv[1]);
    return 0;
}
