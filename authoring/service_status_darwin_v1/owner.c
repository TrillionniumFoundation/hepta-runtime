/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Experimental Darwin POSIX custody boundary for verified HIA components.
 * HIA owns name validation, argv/environment construction, sequence, budgets,
 * capture interpretation, Unicode, observation fields and JSON aggregation.
 * This file owns byte spans, real child/FD custody and explicit OS calls only.
 * It is a native mechanical adapter, not a claim that this C source is HIA.
 */
#define _DARWIN_C_SOURCE 1
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if !defined(__APPLE__) || !defined(__aarch64__)
#error This mechanical owner requires the actual Apple arm64 target.
#endif
_Static_assert(sizeof(void *) == 8 && sizeof(size_t) == 8, "Apple LP64 required");

extern char **environ;
typedef uint32_t (*hia_fn)(const void *, uint64_t, void *, uint64_t, void *, uint64_t);
extern uint32_t service_hia_command(const void *, uint64_t, void *, uint64_t, void *, uint64_t);
extern uint32_t service_hia_controller(const void *, uint64_t, void *, uint64_t, void *, uint64_t);
extern uint32_t service_hia_observation(const void *, uint64_t, void *, uint64_t, void *, uint64_t);

typedef struct { unsigned char *p; size_t n, cap; } Span;
static volatile sig_atomic_t cancelled;
static pid_t initial_parent, active_child;
static int parent_watch = -1, trace_fd = -1;
static unsigned char scratch[1024];

static void on_signal(int sig) { (void)sig; cancelled = 1; }
static uint64_t get(const void *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static void put(void *p, uint64_t v) { memcpy(p, &v, 8); }
static void header(void *p, const char *magic, uint64_t a, uint64_t b) {
    memcpy(p, magic, 8); put((char *)p + 8, a); put((char *)p + 16, b);
}
static uint64_t now_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) || t.tv_sec < 0 ||
            (uint64_t)t.tv_sec > (UINT64_MAX - (uint64_t)t.tv_nsec) / 1000000000u) return UINT64_MAX;
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}
/* Optional caller-owned diagnostic FD. This records actual syscall outcomes;
 * it does not select outcomes, alter policy, or appear in the JSON response. */
static void trace_event(uint64_t event, pid_t pid, int64_t value, int error) {
    if (trace_fd < 0) return;
    int saved = errno;
    uint64_t record[6] = {0, now_ns(), event, (uint64_t)pid, (uint64_t)value, (uint64_t)error};
    memcpy(record, "SVDTEV01", 8);
    (void)write(trace_fd, record, sizeof(record));
    errno = saved;
}
static int reserve(Span *s, size_t need) {
    if (need <= s->cap) return 0;
    size_t cap = s->cap ? s->cap : 4096;
    while (cap < need) { if (cap > SIZE_MAX / 2) { cap = need; break; } cap *= 2; }
    void *p = realloc(s->p, cap);
    if (!p) return -1;
    memset((unsigned char *)p + s->cap, 0, cap - s->cap);
    s->p = p; s->cap = cap; return 0;
}
static int append(Span *s, const void *p, size_t n) {
    if (n > SIZE_MAX - s->n || reserve(s, s->n + n)) return -1;
    if (n) memcpy(s->p + s->n, p, n);
    s->n += n; return 0;
}
static int tick(void) {
    struct timespec t = {0, 1000000};
    return nanosleep(&t, 0);
}
static int check_owner(void) {
    struct pollfd output = {STDOUT_FILENO, 0, 0};
    struct kevent events[4];
    struct timespec zero = {0, 0};
    if (cancelled) return 1;
    if (getppid() != initial_parent) cancelled = 1;
    int n = kevent(parent_watch, 0, 0, events, 4, &zero);
    if (n < 0 && errno != EINTR) cancelled = 1;
    for (int i = 0; i < n; ++i) {
        if ((events[i].filter == EVFILT_PROC && events[i].ident == (uintptr_t)initial_parent
                && (events[i].fflags & NOTE_EXIT))
                || (events[i].filter == EVFILT_WRITE && events[i].ident == STDOUT_FILENO
                    && (events[i].flags & EV_EOF)) || (events[i].flags & EV_ERROR)) cancelled = 1;
    }
    n = poll(&output, 1, 0);
    if ((n < 0 && errno != EINTR) || (output.revents & (POLLERR | POLLHUP | POLLNVAL))) cancelled = 1;
    return cancelled != 0;
}
static int install_owner(void) {
    struct sigaction action;
    memset(&action, 0, sizeof(action)); action.sa_handler = on_signal; sigemptyset(&action.sa_mask);
    int signals[] = {SIGINT, SIGTERM, SIGHUP, SIGPIPE};
    for (unsigned i = 0; i < sizeof(signals) / sizeof(*signals); ++i)
        if (sigaction(signals[i], &action, 0)) return -1;
    initial_parent = getppid();
    int flags = fcntl(STDOUT_FILENO, F_GETFL);
    if (flags < 0 || fcntl(STDOUT_FILENO, F_SETFL, flags | O_NONBLOCK)) return -1;
    parent_watch = kqueue();
    if (parent_watch < 0 || fcntl(parent_watch, F_SETFD, FD_CLOEXEC)) return -1;
    struct kevent events[2];
    int count = 1;
    EV_SET(&events[0], (uintptr_t)initial_parent, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, 0);
    struct stat output;
    if (fstat(STDOUT_FILENO, &output)) return -1;
    if (S_ISFIFO(output.st_mode) || S_ISSOCK(output.st_mode)) {
        /* Darwin poll(events=0) does not watch the write-side EOF transition.
         * EV_EOF belongs to this output channel, not ordinary writability. */
        EV_SET(&events[count], STDOUT_FILENO, EVFILT_WRITE, EV_ADD | EV_CLEAR, 0, 0, 0);
        count++;
    }
    return kevent(parent_watch, events, count, 0, 0, 0);
}
static int nonblock_pipe(int fd[2]) {
    if (pipe(fd)) return -1;
    for (int i = 0; i < 2; ++i) if (fcntl(fd[i], F_SETFD, FD_CLOEXEC)) {
        close(fd[0]); close(fd[1]); return -1;
    }
    if (fcntl(fd[0], F_SETFL, O_NONBLOCK)) { close(fd[0]); close(fd[1]); return -1; }
    return 0;
}
static int reap_original(pid_t pid, int *status) {
    uint64_t start = now_ns();
    if (start == UINT64_MAX || start > UINT64_MAX - 3000000000u) return -1;
    int killed = kill(pid, SIGKILL), error = killed ? errno : 0;
    trace_event(4, pid, killed, error);
    if (killed && error != ESRCH) return -1;
    for (;;) {
        pid_t result = waitpid(pid, status, WNOHANG);
        if (result == pid) { trace_event(5, pid, result, *status); active_child = 0; return 0; }
        if (result < 0 && errno != EINTR) return -1;
        if (now_ns() >= start + 3000000000u) return -1;
        tick();
    }
}
static int consume(int *fd, Span *s) {
    unsigned char buf[16384];
    for (;;) {
        ssize_t n = read(*fd, buf, sizeof(buf));
        if (n > 0) { if (append(s, buf, (size_t)n)) return -1; return 0; }
        if (!n) { close(*fd); *fd = -1; return 0; }
        if (errno == EINTR) continue;
        return errno == EAGAIN ? 0 : -1;
    }
}
/* Decode only the previously qualified immutable HSDCMD01 byte transport. */
static int unpack_command(const Span *s, char **executable, char ***argv, char ***env) {
    if (s->n < 64 || memcmp(s->p, "HSDCMD01", 8)) return -1;
    uint64_t ex = get(s->p + 8), ac = get(s->p + 16), ec = get(s->p + 24);
    if (get(s->p + 32) != 6 || get(s->p + 40) != s->n || get(s->p + 48) || get(s->p + 56)
            || ex >= s->n - 64 || s->p[64 + ex] || ac > SIZE_MAX / sizeof(char *) - 1
            || ec > SIZE_MAX / sizeof(char *) - 1) return -1;
    *argv = calloc((size_t)ac + 1, sizeof(char *)); *env = calloc((size_t)ec + 1, sizeof(char *));
    if (!*argv || !*env) { free(*argv); free(*env); *argv = *env = 0; return -1; }
    size_t at = 65 + (size_t)ex;
    for (uint64_t i = 0; i < ac + ec; ++i) {
        if (s->n - at < 9) goto fail;
        uint64_t n = get(s->p + at);
        if (n >= s->n - at - 8 || s->p[at + 8 + n] || memchr(s->p + at + 8, 0, n)) goto fail;
        (i < ac ? *argv : *env)[i < ac ? i : i - ac] = (char *)s->p + at + 8;
        at += 9 + (size_t)n;
    }
    if (at != s->n || !ac) goto fail;
    *executable = (char *)s->p + 64; return 0;
fail: free(*argv); free(*env); *argv = *env = 0; return -1;
}
static int capture(const Span *cmd, uint64_t duration, Span *wire) {
    int out[2] = {-1,-1}, err[2] = {-1,-1}, status = 0, rc = -1, spawned = 0;
    int kind = 0, reason = 0, error = 0, completed = 0;
    char *ex = 0, **argv = 0, **env = 0;
    Span bytes[2] = {{0}, {0}};
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    int actions_ready = 0, attr_ready = 0;
    uint64_t start = now_ns();
    if (start == UINT64_MAX || duration > UINT64_MAX - start) goto done;
    if (check_owner()) { rc = 1; goto done; }
    if (unpack_command(cmd, &ex, &argv, &env)) goto done;
    if (nonblock_pipe(out) || nonblock_pipe(err)) goto unavailable;
    if (posix_spawn_file_actions_init(&actions)) goto unavailable;
    actions_ready = 1;
    if (posix_spawnattr_init(&attr)) goto unavailable;
    attr_ready = 1;
    sigset_t empty, defaults;
    sigemptyset(&empty); sigemptyset(&defaults);
    sigaddset(&defaults, SIGINT); sigaddset(&defaults, SIGTERM); sigaddset(&defaults, SIGHUP); sigaddset(&defaults, SIGPIPE);
    if (posix_spawnattr_setsigmask(&attr, &empty) || posix_spawnattr_setsigdefault(&attr, &defaults)
            || posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)
            || posix_spawn_file_actions_adddup2(&actions, out[1], 1)
            || posix_spawn_file_actions_adddup2(&actions, err[1], 2)
            || posix_spawn_file_actions_addclose(&actions, out[0])
            || posix_spawn_file_actions_addclose(&actions, err[0])
            || posix_spawn_file_actions_addclose(&actions, out[1])
            || posix_spawn_file_actions_addclose(&actions, err[1])) goto unavailable;
    if (check_owner()) { rc = 1; goto done; }
    error = posix_spawnp(&active_child, ex, &actions, &attr, argv, env);
    if (error) { active_child = 0; goto unavailable; }
    trace_event(3, active_child, 0, 0);
    spawned = 1;
    close(out[1]); out[1] = -1; close(err[1]); err[1] = -1;
    for (;;) {
        if (check_owner()) { rc = 1; goto done; }
        if (out[0] >= 0 && consume(&out[0], &bytes[0])) goto unavailable;
        if (err[0] >= 0 && consume(&err[0], &bytes[1])) goto unavailable;
        if (!completed) {
            pid_t p = waitpid(active_child, &status, WNOHANG);
            if (p == active_child) { trace_event(5, active_child, p, status); completed = 1; active_child = 0; }
            else if (p < 0 && errno != EINTR) goto unavailable;
        }
        if (completed && out[0] < 0 && err[0] < 0) break;
        uint64_t now = now_ns();
        if (now == UINT64_MAX) goto done;
        if (now >= start + duration) { kind = 1; reason = 403; error = 0; break; }
        struct pollfd fds[2] = {{out[0], POLLIN, 0}, {err[0], POLLIN, 0}};
        if (poll(fds, 2, 1) < 0 && errno != EINTR) goto unavailable;
    }
    goto assemble;
unavailable:
    kind = 1; reason = 404; error = error ? error : errno;
    if (error < 0 || error > 4095) error = 0;
assemble:
    if (spawned && !completed && active_child) {
        if (reap_original(active_child, &status)) goto done;
        completed = 1;
    }
    if (bytes[0].n > SIZE_MAX - 64 || bytes[1].n > SIZE_MAX - 64 - bytes[0].n
            || reserve(wire, 64 + bytes[0].n + bytes[1].n)) goto done;
    memset(wire->p, 0, 64); memcpy(wire->p, "SVCCP001", 8);
    put(wire->p + 8, kind); put(wire->p + 16, reason); put(wire->p + 24, error);
    put(wire->p + 32, (uint32_t)status); put(wire->p + 40, bytes[0].n); put(wire->p + 48, bytes[1].n);
    wire->n = 64;
    if (append(wire, bytes[0].p, bytes[0].n) || append(wire, bytes[1].p, bytes[1].n)) goto done;
    rc = 0;
done:
    if (spawned && !completed && active_child && reap_original(active_child, &status)) rc = -1;
    for (int i = 0; i < 2; ++i) { if (out[i] >= 0) close(out[i]); if (err[i] >= 0) close(err[i]); free(bytes[i].p); }
    if (actions_ready) posix_spawn_file_actions_destroy(&actions);
    if (attr_ready) posix_spawnattr_destroy(&attr);
    free(argv); free(env); return rc;
}
static int hia( hia_fn fn, const void *p, size_t n, Span *out, Span *work, uint32_t *result) {
    *result = fn(p, n, out->p, out->cap, work ? work->p : scratch, work ? work->cap : sizeof(scratch));
    return *result >= 0xffff0000u ? -1 : 0;
}
static int aggregate(const void *p, size_t n, Span *out, Span *work) {
    for (;;) {
        uint32_t code = service_hia_controller(p, n, out->p, out->cap, work->p, work->cap);
        if (code != 0xfffffffeu) {
            if (code >= 0xffff0000u || code > out->cap) return -1;
            out->n = code; return 0;
        }
        if (out->cap == SIZE_MAX || work->cap == SIZE_MAX || reserve(out, out->cap + 1)
                || reserve(work, work->cap + 1)) return -1;
    }
}
int main(int argc, char **argv) {
    int exit_code = 75;
    unsigned char request[8721] = {0}, plan[1040] = {0}, control[24] = {0};
    unsigned char action[32] = {0}, sequence[64] = {0}, budget[32] = {0};
    Span env = {0}, command_in = {0}, command = {0}, captured = {0}, normalized = {0}, row_in = {0}, row = {0};
    Span aggregate_in = {0}, final = {0}, aggregate_work = {0};
    size_t request_size = 0, env_count = 0;
    uint32_t code;
    if (argc != 1) {
        if (argc != 3 || strcmp(argv[1], "--owner-trace-fd")) return 64;
        char *end = 0;
        long descriptor = strtol(argv[2], &end, 10);
        if (!end || *end || descriptor < 3 || descriptor > INT_MAX) return 64;
        trace_fd = (int)descriptor;
        int flags = fcntl(trace_fd, F_GETFL);
        if (flags < 0 || (flags & O_ACCMODE) == O_RDONLY || fcntl(trace_fd, F_SETFD, FD_CLOEXEC)
                || fcntl(trace_fd, F_SETFL, flags | O_NONBLOCK)) return 64;
    }
    trace_event(1, getpid(), 0, 0);
    if (install_owner()) goto done;
    for (char **entry = environ; *entry; ++entry) {
        size_t n = strlen(*entry);
        if (n > 8388608u - 9 || env.n > 8388608u - 9 - n || append(&env, &n, 8)
                || append(&env, *entry, n + 1)) goto done;
        env_count++;
    }
    for (;;) {
        if (check_owner()) { exit_code = 130; goto done; }
        struct pollfd input = {0, POLLIN, 0};
        int ready = poll(&input, 1, 1);
        if (ready < 0) { if (errno == EINTR) continue; goto done; }
        if (!ready) continue;
        ssize_t n = read(0, request + request_size, sizeof(request) - request_size);
        if (n < 0) { if (errno == EINTR) continue; goto done; }
        if (!n) { trace_event(2, getpid(), 0, 0); break; }
        request_size += (size_t)n;
        if (request_size > 8720) { exit_code = 64; goto done; }
    }
    code = service_hia_controller(request, request_size, plan, sizeof(plan), scratch, sizeof(scratch));
    if (code >= 0xffff0000u || code < 32) { exit_code = 64; goto done; }
    uint64_t count = get(plan + 8);
    if (reserve(&final, 4096) || reserve(&aggregate_work, 4096)) goto done;
    header(control, "SVCAG001", 0, count);
    if (aggregate(control, 24, &final, &aggregate_work) || final.n) goto done;
    header(control, "SVCSQ001", 0, count);
    if (service_hia_controller(control, 24, action, 32, sequence, 64) != 32) goto done;
    uint64_t started = now_ns();
    if (started == UINT64_MAX) goto done;
    for (;;) {
        if (check_owner()) { exit_code = 130; goto done; }
        uint64_t state = get(action + 8), index = get(action + 16);
        if (state == 3) break;
        if (state != 1 || index >= count) goto done;
        uint64_t offset = get(plan + 16 + index * 16), size = get(plan + 24 + index * 16);
        if (offset > request_size || size > request_size - offset) goto done;
        uint64_t now = now_ns();
        if (now == UINT64_MAX) goto done;
        header(control, "SVCBG001", started, now);
        if (service_hia_controller(control, 24, budget, 32, scratch, sizeof(scratch)) != 32) goto done;
        uint64_t answer = get(budget + 8), result = 0, outlen = 0, errlen = 0;
        if (answer == 0) {
            if (size > SIZE_MAX - 32 || env.n > SIZE_MAX - 32 - size
                    || reserve(&command_in, 32 + size + env.n)) goto done;
            header(command_in.p, "SVDMD001", size, env.n); put(command_in.p + 24, env_count);
            memcpy(command_in.p + 32, request + offset, size);
            if (env.n) memcpy(command_in.p + 32 + size, env.p, env.n);
            command_in.n = 32 + size + env.n;
            if (command_in.n > SIZE_MAX - 1024 || reserve(&command, command_in.n + 1024)) goto done;
            if (hia(service_hia_command, command_in.p, command_in.n, &command, 0, &code)
                    || code != 64 || get(command.p + 8)) goto done;
            size_t extent = get(command.p + 16);
            if (extent > command.cap - 64) goto done;
            Span payload = {command.p + 64, extent, extent};
            int result_capture = capture(&payload, get(budget + 16), &captured);
            if (result_capture) { if (result_capture == 1) exit_code = 130; goto done; }
            if (reserve(&normalized, captured.n)) goto done;
            if (hia(service_hia_controller, captured.p, captured.n, &normalized, 0, &code) || code != 40) goto done;
            answer = get(normalized.p + 8); result = get(normalized.p + 16);
            outlen = get(normalized.p + 24); errlen = get(normalized.p + 32);
            if (outlen > normalized.cap - 64 || errlen > normalized.cap - 64 - outlen) goto done;
        } else if (answer != 1) goto done;
        if (size > SIZE_MAX - 48 || outlen > SIZE_MAX - 48 - size || errlen > SIZE_MAX - 48 - size - outlen
                || reserve(&row_in, 48 + size + outlen + errlen)) goto done;
        header(row_in.p, "SVDOBS01", size, answer); put(row_in.p + 24, result);
        put(row_in.p + 32, outlen); put(row_in.p + 40, errlen);
        memcpy(row_in.p + 48, request + offset, size);
        if (outlen + errlen) memcpy(row_in.p + 48 + size, normalized.p + 64, outlen + errlen);
        row_in.n = 48 + size + outlen + errlen;
        header(control, "SVCSQ001", 1, 0);
        if (service_hia_controller(control, 24, action, 32, sequence, 64) != 32 || get(action + 8) != 2) goto done;
        if (reserve(&row, 4096)) goto done;
        for (;;) {
            code = service_hia_observation(row_in.p, row_in.n, row.p, row.cap, scratch, sizeof(scratch));
            if (code != 0xfffffffeu) break;
            if (row.cap == SIZE_MAX || reserve(&row, row.cap + 1)) goto done;
        }
        if (code >= 0xffff0000u || code > row.cap || reserve(&aggregate_in, 24 + (size_t)code)) goto done;
        header(aggregate_in.p, "SVCAG001", 1, index); memcpy(aggregate_in.p + 24, row.p, code);
        if (aggregate(aggregate_in.p, 24 + (size_t)code, &final, &aggregate_work)) goto done;
        header(control, "SVCSQ001", 2, 0);
        if (service_hia_controller(control, 24, action, 32, sequence, 64) != 32) goto done;
    }
    if (!final.n) goto done;
    for (size_t at = 0; at < final.n;) {
        if (check_owner()) { exit_code = 130; goto done; }
        ssize_t n = write(1, final.p + at, final.n - at);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) { struct pollfd out = {1, POLLOUT, 0}; poll(&out, 1, 1); continue; }
        if (n <= 0) goto done;
        at += (size_t)n;
    }
    exit_code = 0;
done:
    if (active_child) { int status; if (reap_original(active_child, &status)) exit_code = 75; }
    if (parent_watch >= 0) close(parent_watch);
    Span *spans[] = {&env,&command_in,&command,&captured,&normalized,&row_in,&row,&aggregate_in,&final,&aggregate_work};
    for (unsigned i = 0; i < sizeof(spans)/sizeof(*spans); ++i) free(spans[i]->p);
    trace_event(6, getpid(), exit_code, 0);
    return exit_code;
}
