/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Test-only exports and a thread-local syscall fault. Never linked to production.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include "observation_status_helpers_native_bridge.h"

void *status_test_new(void *image, void **cell) {
    return runtime_observation_status_helpers_new(image, cell);
}
uint64_t status_test_selected(void *cap, uint64_t role, void *out, uint64_t n) {
    return runtime_observation_status_helpers_selected(cap, role, out, n);
}
uint64_t status_test_acquire(void *cap, uint64_t role, void *out, uint64_t n) {
    return runtime_observation_status_helpers_acquire(cap, role, out, n);
}
uint64_t status_test_free(void *cap) {
    return runtime_observation_status_helpers_free(cap);
}

/* No TSYNC: this filter lasts only on the disposable calling test thread.
 * A later call on the unfiltered parent proves sticky failure versus retry.
 */
int status_test_dup_eintr(int fd) {
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fcntl, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, F_DUPFD_CLOEXEC, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)fd, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EINTR),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { (unsigned short)(sizeof(code) / sizeof(code[0])), code };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
}

/* These intentionally forged policies test only the carrier's private ABI.
 * Actual installed cases pass the admitted HIA image directly to the carrier.
 */
static unsigned char replies[2][112];
static uint64_t returns[2];
static uint64_t calls;
static uint64_t fake_policy(const void *in, uint64_t n, void *out, uint64_t cap,
                            void *work, uint64_t workcap) {
    (void)in; (void)n; (void)work; (void)workcap;
    uint64_t index = calls++ != 0;
    if (cap >= 112) memcpy(out, replies[index], 112);
    return returns[index];
}
void *status_test_fake_policy(const void *first, uint64_t first_return,
                             const void *second, uint64_t second_return) {
    memcpy(replies[0], first, 112);
    memcpy(replies[1], second, 112);
    returns[0] = first_return;
    returns[1] = second_return;
    calls = 0;
    return (void *)fake_policy;
}
uint64_t status_test_fake_calls(void) { return calls; }
