/*
 * KORU Phase 02 PoC: pidfd identity verification, exit race, stop-ownership,
 * same-UID SIGCONT self-resume attack, and multi-process fan-out impact.
 *
 * Safety: Only spawns and signals its own synthetic child processes operating
 * inside mkdtemp("/tmp/koru-poc-pidfd-XXXXXX").
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int sys_pidfd_open(pid_t pid, unsigned int flags) {
    return (int)syscall(SYS_pidfd_open, pid, flags);
}

static int sys_pidfd_send_signal(int pidfd, int sig, siginfo_t *info, unsigned int flags) {
    return (int)syscall(SYS_pidfd_send_signal, pidfd, sig, info, flags);
}

struct proc_state {
    char state_char;
    int tracer_pid;
    unsigned long long starttime;
    char exe[PATH_MAX];
};

static int read_proc_state(pid_t pid, struct proc_state *out) {
    memset(out, 0, sizeof(*out));
    char path[128];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "State:", 6) == 0) {
            char *p = line + 6;
            while (*p == ' ' || *p == '\t') p++;
            out->state_char = *p;
        } else if (strncmp(line, "TracerPid:", 10) == 0) {
            sscanf(line + 10, "%d", &out->tracer_pid);
        }
    }
    fclose(f);

    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    f = fopen(path, "r");
    if (!f) return -1;
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    fclose(f);
    char *rparen = strrchr(buf, ')');
    if (!rparen) return -1;
    /* Field 3 is state (after ") "), field 22 is starttime -> 20th token after ") " */
    char *p = rparen + 2;
    int field = 3;
    while (*p && field < 22) {
        while (*p && *p != ' ') p++;
        while (*p == ' ') p++;
        field++;
    }
    out->starttime = strtoull(p, NULL, 10);

    snprintf(path, sizeof(path), "/proc/%d/exe", pid);
    ssize_t rl = readlink(path, out->exe, sizeof(out->exe) - 1);
    if (rl > 0) out->exe[rl] = '\0';
    return 0;
}

static void test_pidfd_exit_race(void) {
    printf("=== 1. pidfd Identity, Suspend/Resume & Exit Race Test ===\n");
    pid_t child = fork();
    if (child == 0) {
        for (;;) pause();
        _exit(0);
    }

    int pfd = sys_pidfd_open(child, 0);
    struct proc_state ps1;
    read_proc_state(child, &ps1);
    printf("  child pid=%d starttime=%llu pidfd=%d state=%c\n",
           child, ps1.starttime, pfd, ps1.state_char);

    /* Suspend via pidfd_send_signal */
    int rc = sys_pidfd_send_signal(pfd, SIGSTOP, NULL, 0);
    int wstatus = 0;
    waitpid(child, &wstatus, WUNTRACED);
    struct proc_state ps2;
    read_proc_state(child, &ps2);
    printf("  after pidfd SIGSTOP: rc=%d stopped=%d proc_state=%c tracer=%d\n",
           rc, WIFSTOPPED(wstatus), ps2.state_char, ps2.tracer_pid);

    /* Resume via pidfd_send_signal */
    rc = sys_pidfd_send_signal(pfd, SIGCONT, NULL, 0);
    usleep(20000);
    struct proc_state ps3;
    read_proc_state(child, &ps3);
    printf("  after pidfd SIGCONT: rc=%d proc_state=%c\n", rc, ps3.state_char);

    /* Terminate and reap child -> test stale pidfd behavior (PID reuse defense) */
    sys_pidfd_send_signal(pfd, SIGTERM, NULL, 0);
    waitpid(child, &wstatus, 0);
    int rc_after_reap = sys_pidfd_send_signal(pfd, 0, NULL, 0);
    printf("  pidfd_send_signal(sig=0) after exit+reap: rc=%d errno=%d (%s) [PID reuse immune]\n",
           rc_after_reap, rc_after_reap < 0 ? errno : 0,
           rc_after_reap < 0 ? strerror(errno) : "OK");
    close(pfd);
}

static void test_stop_ownership(void) {
    printf("\n=== 2. Stop-Ownership Discrimination Tests ===\n");

    /* Case A: Externally stopped process (no KORU incident) -> must NOT resume */
    pid_t ext = fork();
    if (ext == 0) {
        raise(SIGSTOP);
        _exit(0);
    }
    int st = 0;
    waitpid(ext, &st, WUNTRACED);
    struct proc_state ps_ext;
    read_proc_state(ext, &ps_ext);
    int koru_has_incident = 0;
    const char *verdict_ext = (!koru_has_incident) ? "REFUSE_NOT_KORU_OWNED" : "ALLOW";
    printf("  Case A (externally stopped, no incident): state=%c tracer=%d -> verdict=%s\n",
           ps_ext.state_char, ps_ext.tracer_pid, verdict_ext);
    kill(ext, SIGKILL);
    waitpid(ext, &st, 0);

    /* Case B: Traced process (ptrace / gdb simulation) -> TracerPid != 0 -> AMBIGUOUS */
    pid_t traced = fork();
    if (traced == 0) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        raise(SIGSTOP);
        _exit(0);
    }
    waitpid(traced, &st, WUNTRACED);
    struct proc_state ps_tr;
    read_proc_state(traced, &ps_tr);
    const char *verdict_tr = (ps_tr.tracer_pid != 0) ? "AMBIGUOUS_TRACER_PRESENT_REQUIRE_CONFIRM" : "OWNED";
    printf("  Case B (ptrace-stopped process):          state=%c tracer=%d -> verdict=%s\n",
           ps_tr.state_char, ps_tr.tracer_pid, verdict_tr);
    ptrace(PTRACE_KILL, traced, NULL, NULL);
    waitpid(traced, &st, 0);
}

static void test_same_uid_sigcont_bypass(const char *root) {
    printf("\n=== 3. Same-UID Attacker Self-SIGCONT Bypass Proof (T-07 / ADR-010) ===\n");
    char counter_file[PATH_MAX];
    snprintf(counter_file, sizeof(counter_file), "%s/attacker_writes.log", root);

    /* Worker process writing files continuously */
    pid_t worker = fork();
    if (worker == 0) {
        int fd = open(counter_file, O_CREAT | O_WRONLY | O_TRUNC, 0600);
        for (int i = 0; i < 500; i++) {
            if (write(fd, "W", 1) < 0) break;
            usleep(2000);
        }
        close(fd);
        _exit(0);
    }

    usleep(30000);
    int pfd = sys_pidfd_open(worker, 0);
    sys_pidfd_send_signal(pfd, SIGSTOP, NULL, 0);
    int st = 0;
    waitpid(worker, &st, WUNTRACED);

    struct stat sb_stopped;
    stat(counter_file, &sb_stopped);

    /* Same-UID sibling attacker sends SIGCONT */
    pid_t helper = fork();
    if (helper == 0) {
        kill(worker, SIGCONT);
        _exit(0);
    }
    waitpid(helper, NULL, 0);

    usleep(60000);
    struct proc_state ps_after;
    read_proc_state(worker, &ps_after);
    struct stat sb_after;
    stat(counter_file, &sb_after);

    printf("  bytes_at_stop=%lld bytes_60ms_after_same_uid_SIGCONT=%lld state_now=%c -> bypass_succeeded=%s\n",
           (long long)sb_stopped.st_size,
           (long long)sb_after.st_size,
           ps_after.state_char,
           (sb_after.st_size > sb_stopped.st_size) ? "YES (SIGSTOP alone bypassed!)" : "NO");

    sys_pidfd_send_signal(pfd, SIGKILL, NULL, 0);
    waitpid(worker, &st, 0);
    close(pfd);
}

static void test_multiprocess_fanout(const char *root) {
    printf("\n=== 4. Multi-Process Fan-Out (4 workers, stopping 1 worker) ===\n");
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/fanout", root);
    mkdir(dir, 0700);

    pid_t workers[4];
    for (int w = 0; w < 4; w++) {
        workers[w] = fork();
        if (workers[w] == 0) {
            char p[PATH_MAX];
            for (int i = 0; i < 40; i++) {
                snprintf(p, sizeof(p), "%s/w%d_f%02d.enc", dir, w, i);
                int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0600);
                if (fd >= 0) {
                    if (write(fd, "ENC", 3) < 0) {}
                    close(fd);
                }
                usleep(5000);
            }
            _exit(0);
        }
    }

    /* Stop only worker[0] after 25ms (MVP single-process policy) */
    usleep(25000);
    int pfd0 = sys_pidfd_open(workers[0], 0);
    sys_pidfd_send_signal(pfd0, SIGSTOP, NULL, 0);
    int st = 0;
    waitpid(workers[0], &st, WUNTRACED);

    /* Wait for workers 1..3 to finish */
    for (int w = 1; w < 4; w++) waitpid(workers[w], &st, 0);

    /* Count files created by worker 0 vs workers 1..3 */
    int c0 = 0, c_others = 0;
    char p[PATH_MAX];
    for (int w = 0; w < 4; w++) {
        for (int i = 0; i < 40; i++) {
            snprintf(p, sizeof(p), "%s/w%d_f%02d.enc", dir, w, i);
            if (access(p, F_OK) == 0) {
                if (w == 0) c0++;
                else c_others++;
            }
        }
    }
    printf("  stopped worker[0] wrote=%d/40 files; unstopped workers[1..3] wrote=%d/120 files\n",
           c0, c_others);

    sys_pidfd_send_signal(pfd0, SIGKILL, NULL, 0);
    waitpid(workers[0], &st, 0);
    close(pfd0);
}

int main(void) {
    char tmpl[] = "/tmp/koru-poc-pidfd-XXXXXX";
    char *root = mkdtemp(tmpl);
    if (!root) {
        perror("mkdtemp");
        return 1;
    }
    test_pidfd_exit_race();
    test_stop_ownership();
    test_same_uid_sigcont_bypass(root);
    test_multiprocess_fanout(root);

    char cmd[PATH_MAX + 32];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", root);
    if (system(cmd) != 0) {}
    return 0;
}
