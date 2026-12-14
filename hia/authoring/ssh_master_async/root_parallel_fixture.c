/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* C supplies fixtures, scheduling and observations; HIA owns every root. */
#define _GNU_SOURCE
#include "root.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
extern void ssh_root_hia(void);
enum { COUNT = 32 };
static struct hia_root_continuation states[COUNT], refused, foreign;
static int journal;
static uint64_t observations, reentrant_busy;
static pthread_mutex_t barrier_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t barrier = PTHREAD_COND_INITIALIZER;
static int hold, held, released;

static uint64_t word(const void *p, size_t at) {
    uint64_t value; memcpy(&value, (const unsigned char *)p + at, 8); return value;
}
static void put(void *p, size_t at, uint64_t value) {
    memcpy((unsigned char *)p + at, &value, 8);
}
static void all_write(const void *data, size_t size) {
    const unsigned char *p = data;
    while (size) {
        ssize_t n = write(journal, p, size);
        if (n < 0 && errno == EINTR) continue;
        assert(n > 0); p += n; size -= (size_t)n;
    }
}
static void observed(void *opaque, const void *record, size_t size) {
    uint64_t index = (uintptr_t)opaque, head[2] = {index, size};
    assert(index < COUNT && size <= 33408);
    assert(ssh_root_async_step(&states[index], sizeof(states[index])) == -16);
    ++reentrant_busy; ++observations;
    all_write(head, sizeof(head)); all_write(record, size);
    assert(pthread_mutex_lock(&barrier_lock) == 0);
    if (hold) {
        held = 1; assert(pthread_cond_signal(&barrier) == 0);
        while (!released) assert(pthread_cond_wait(&barrier, &barrier_lock) == 0);
        hold = 0;
    }
    assert(pthread_mutex_unlock(&barrier_lock) == 0);
}
static size_t request(unsigned char *out, unsigned index, const char *parent, int remove) {
    memset(out, 0, 4224); memcpy(out, "HSMRQ001", 8);
    put(out, 8, (uint64_t)remove); put(out, 16, index + 1);
    put(out, 24, 0x9111); put(out, 32, (uintptr_t)&states[index]);
    put(out, 40, (uint64_t)geteuid());
    size_t length = remove ? 0 : strlen(parent);
    put(out, 48, length); memcpy(out + 128, parent, length);
    return 128 + length;
}
static struct hia_root_view view(unsigned index, intptr_t status) {
    struct hia_root_view result;
    assert(ssh_root_async_view(&states[index], sizeof(states[index]), &result, sizeof(result)) == status);
    assert(result.state == (uintptr_t)&states[index] && result.status == (uint64_t)status);
    return result;
}
static void *one_step(void *unused) {
    (void)unused;
    return (void *)(intptr_t)ssh_root_async_step(&states[0], sizeof(states[0]));
}
int main(int argc, char **argv) {
    assert(argc == 2);
    journal = open(argv[1], O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    assert(journal >= 0);
    char parent[] = "/tmp/hra-parallel-XXXXXX";
    assert(mkdtemp(parent));
    unsigned char input[4224];
    intptr_t status[COUNT];
    size_t size = request(input, 0, parent, 0);
    put(input, 16, 0);
    assert(ssh_root_async_start(&refused, sizeof(refused), (void *)ssh_root_hia,
        input, size, NULL) == -22);
    for (size_t i = 0; i < sizeof(refused.bytes); ++i) assert(refused.bytes[i] == 0);
    for (unsigned i = 0; i < COUNT; ++i) {
        size = request(input, i, parent, 0);
        struct hia_root_observer observer = {observed, (void *)(uintptr_t)i};
        status[i] = ssh_root_async_start(&states[i], sizeof(states[i]), (void *)ssh_root_hia,
            input, size, &observer);
        assert(status[i] == 2);
        struct hia_root_view initial = view(i, 2);
        assert(initial.calls == 1 && initial.syscall_attempts == 0);
        assert(ssh_root_async_retire(&states[i], sizeof(states[i])) == -16);
    }
    memcpy(&foreign, &states[0], sizeof(foreign));
    assert(ssh_root_async_step(&foreign, sizeof(foreign)) == -22);
    assert(pthread_mutex_lock(&barrier_lock) == 0);
    hold = 1;
    pthread_t worker; assert(pthread_create(&worker, NULL, one_step, NULL) == 0);
    while (!held) assert(pthread_cond_wait(&barrier, &barrier_lock) == 0);
    assert(ssh_root_async_step(&states[0], sizeof(states[0])) == -16);
    released = 1; assert(pthread_cond_signal(&barrier) == 0);
    assert(pthread_mutex_unlock(&barrier_lock) == 0);
    void *returned; assert(pthread_join(worker, &returned) == 0);
    status[0] = (intptr_t)returned; assert(status[0] == 2);
    uint64_t step_attempts = 1;
    for (;;) {
        unsigned pending = 0;
        for (unsigned i = 0; i < COUNT; ++i) if (status[i] == 2) {
            struct hia_root_view before = view(i, 2);
            status[i] = ssh_root_async_step(&states[i], sizeof(states[i]));
            assert(status[i] == 0 || status[i] == 2);
            struct hia_root_view after = view(i, status[i]);
            assert(after.syscall_attempts == before.syscall_attempts + 1);
            assert(after.calls == before.calls + 1); ++step_attempts;
            pending += status[i] == 2;
        }
        if (!pending) break;
    }
    char roots[COUNT][128];
    struct stat original[COUNT];
    for (unsigned i = 0; i < COUNT; ++i) {
        struct hia_root_view made = view(i, 0);
        assert(!memcmp(made.output, "HSMRR001", 8) && word(made.output, 8) == 0);
        assert(word(made.output, 64) == 2 && word(made.output, 88) < sizeof(roots[i]));
        memcpy(roots[i], made.output + 128, word(made.output, 88));
        roots[i][word(made.output, 88)] = 0;
        assert(lstat(roots[i], &original[i]) == 0);
        assert(S_ISDIR(original[i].st_mode) && (original[i].st_mode & 0777) == 0700);
        assert((uint64_t)original[i].st_dev == word(made.output, 72));
        assert((uint64_t)original[i].st_ino == word(made.output, 80));
        assert(ssh_root_async_retire(&states[i], sizeof(states[i])) == -16);
        for (unsigned j = 0; j < i; ++j) assert(strcmp(roots[i], roots[j]));
        if (i % 2) {
            struct sockaddr_un address = {.sun_family = AF_UNIX};
            int n = snprintf(address.sun_path, sizeof(address.sun_path), "%s/c", roots[i]);
            assert(n > 0 && (size_t)n < sizeof(address.sun_path));
            int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0); assert(fd >= 0);
            assert(bind(fd, (void *)&address, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + (size_t)n + 1)) == 0);
            assert(close(fd) == 0);
        }
        size = request(input, i, parent, 1);
        put(input, 16, i + 1000);
        assert(ssh_root_async_advance(&states[i], sizeof(states[i]), input, size) == -22);
        struct hia_root_view rejected = view(i, 0);
        assert(!memcmp(made.output, rejected.output, sizeof(made.output)));
        assert(made.syscall_attempts == rejected.syscall_attempts);
        size = request(input, i, parent, 1);
        status[i] = ssh_root_async_advance(&states[i], sizeof(states[i]), input, size);
        assert(status[i] == 2);
    }
    for (;;) {
        unsigned pending = 0;
        for (unsigned i = 0; i < COUNT; ++i) if (status[i] == 2) {
            struct hia_root_view before = view(i, 2);
            status[i] = ssh_root_async_step(&states[i], sizeof(states[i]));
            assert(status[i] == 0 || status[i] == 2);
            struct hia_root_view after = view(i, status[i]);
            assert(after.syscall_attempts == before.syscall_attempts + 1);
            assert(after.calls == before.calls + 1); ++step_attempts;
            pending += status[i] == 2;
        }
        if (!pending) break;
    }
    for (unsigned i = 0; i < COUNT; ++i) {
        struct hia_root_view removed = view(i, 0);
        assert(word(removed.output, 8) == 0 && word(removed.output, 64) == 3);
        struct stat now; errno = 0; assert(lstat(roots[i], &now) == -1 && errno == ENOENT);
        assert(ssh_root_async_retire(&states[i], sizeof(states[i])) == 0);
        assert(ssh_root_async_step(&states[i], sizeof(states[i])) == -22);
    }
    assert(rmdir(parent) == 0); assert(close(journal) == 0);
    printf("{\"status\":\"ROOT_CONTINUATION_PARALLEL_PASS\",\"roots\":%d,"
        "\"socket_entries\":16,\"native_calls\":%llu,\"one_effect_steps\":%llu,"
        "\"reentrant_refusals\":%llu,\"actual_concurrent_same_state_refusals\":1,"
        "\"all_original_roots_retired\":true}\n", COUNT, (unsigned long long)observations,
        (unsigned long long)step_attempts, (unsigned long long)reentrant_busy);
    return 0;
}
