/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Actual scheduling barriers in observation/Entry callbacks only. The native
 * actor and its locks, queue publication and terminal replies are unchanged.
 */
#define main retained_api_fixture_main
#include "actor_fixture.c"
#undef main
#include <pthread.h>
#include <time.h>

static unsigned held, resume_original;
static int ordering;
static uint64_t holding_tid;
static intptr_t submitted_request;
static void *original_context;

static uint64_t monotonic_ns(void) {
    struct timespec value;
    if (raw3(228, CLOCK_MONOTONIC, (long)&value, 0) != 0) fatal();
    return (uint64_t)value.tv_sec * UINT64_C(1000000000) + (uint64_t)value.tv_nsec;
}

static void original_barrier(void) {
    if (__atomic_exchange_n(&held, 1, __ATOMIC_ACQ_REL)) return;
    holding_tid = (uint64_t)raw3(186, 0, 0, 0);
    uint64_t deadline = monotonic_ns() + UINT64_C(5000000000);
    const struct timespec tick = {0, 1000000};
    while (!__atomic_load_n(&resume_original, __ATOMIC_ACQUIRE)) {
        if (monotonic_ns() >= deadline) fatal();
        raw3(35, (long)&tick, 0, 0);
    }
}

static void observe_and_hold(void *opaque, const void *raw, size_t length) {
    observe(opaque, raw, length);
    uint64_t policy = word(raw, 48), op = word(raw, 128 + 8);
    if ((ordering == 1 && policy == 1 && op == 1) ||
        (ordering == 2 && policy == 3 && op == 8)) original_barrier();
}

static intptr_t enter_and_hold(void *opaque, void **guard) {
    intptr_t result = enter(opaque, guard);
    if (ordering == 3) original_barrier();
    return result;
}

static void *original_submit(void *unused) {
    (void)unused;
    unsigned char frame[512] = {0};
    uint64_t *header = (uint64_t *)frame;
    const char *program = "/bin/sleep";
    const char *values[] = {"sleep", "30", "PATH=/usr/bin:/bin"};
    memcpy(frame, "HSDCMD01", 8);
    header[1] = strlen(program); header[2] = 2; header[3] = 1; header[4] = 7;
    size_t at = 64;
    memcpy(frame + at, program, strlen(program) + 1); at += strlen(program) + 1;
    for (size_t i = 0; i < 3; ++i) {
        uint64_t length = strlen(values[i]);
        memcpy(frame + at, &length, 8); at += 8;
        memcpy(frame + at, values[i], (size_t)length + 1); at += (size_t)length + 1;
    }
    header[5] = at;
    uint64_t options[8] = {monotonic_ns() + UINT64_C(20000000000), 0,
        (uint64_t)enter_and_hold, (uint64_t)&entries[0], (uint64_t)release_guard,
        (uint64_t)drop_entry, 0, 0};
    submitted_request = ssh_direct_submit(original_context, frame, at, NULL, 0, options);
    return NULL;
}

static intptr_t wait_join(void) {
    uint64_t deadline = monotonic_ns() + UINT64_C(5000000000);
    intptr_t result;
    while ((result = ssh_direct_shutdown(original_context)) == 1) {
        if (monotonic_ns() >= deadline) fatal();
        usleep(1000);
    }
    return result;
}

int main(int argc, char **argv) {
    if (argc != 3) return 64;
    ordering = atoi(argv[2]);
    if (ordering < 1 || ordering > 3) return 64;
    journal_fd = open(argv[1], O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (journal_fd < 0) return 65;
    intptr_t context = ssh_direct_start(observe_and_hold, NULL);
    if (context <= 0) return 66;
    original_context = (void *)context;
    pthread_t submitting;
    if (pthread_create(&submitting, NULL, original_submit, NULL) != 0) return 67;
    uint64_t deadline = monotonic_ns() + UINT64_C(5000000000);
    while (!__atomic_load_n(&held, __ATOMIC_ACQUIRE)) {
        if (monotonic_ns() >= deadline) return 68;
        usleep(1000);
    }
    if (ssh_direct_freeze() != 0) return 69;
    intptr_t first_join = ordering == 1 ? wait_join() : ssh_direct_shutdown(original_context);
    if (first_join != (ordering == 1 ? 0 : 1)) return 70;
    __atomic_store_n(&resume_original, 1, __ATOMIC_RELEASE);
    if (pthread_join(submitting, NULL) != 0 || submitted_request <= 0) return 71;
    uint64_t owner[12] = {0}, caller[12] = {0};
    void *request = (void *)submitted_request;
    deadline = monotonic_ns() + UINT64_C(5000000000);
    while (ssh_direct_result(request, owner) == 1) {
        if (monotonic_ns() >= deadline) return 72;
        usleep(1000);
    }
    if (ssh_direct_capture_result(request, caller) != 0 || caller[2] != 1 || owner[2] != 1) return 73;
    if (caller[7] != 0 || caller[9] != 0) return 74;
    uint64_t pid = word(request, 80), pgid = word(request, 496);
    if (ordering == 3) {
        if (!pid || pgid != pid || entries[0].calls != 1 || entries[0].drops != 1 || entries[0].unused != 0) return 75;
    } else {
        if (pid || entries[0].calls || entries[0].drops || entries[0].unused != 1) return 75;
    }
    if (ssh_direct_request_release(request) < 0 || wait_join() != 0 || ssh_direct_join_result(original_context) != 0) return 77;
    if (word(original_context, 112) != 0 || word(original_context, 48) != 0 ||
        word(original_context, 200) != word(original_context, 208) ||
        word(original_context, 216) != (uint64_t)(ordering == 3) ||
        word(original_context, 216) != word(original_context, 224)) return 78;
    printf("{\"ordering\":%d,\"native_pid\":%ld,\"holding_tid\":%llu,\"original_pid\":%llu,"
        "\"original_pgid\":%llu,\"owner_join_before_unblock\":%s,\"caller_kind\":%llu,"
        "\"caller_reason\":%llu,\"entry_calls\":%llu,\"guard_drops\":%llu,\"unused_entry_drops\":%llu,"
        "\"allocated\":%llu,\"freed\":%llu,\"spawned\":%llu,\"reaped\":%llu,\"owner_clear_tid\":%llu}\n",
        ordering, (long)getpid(), (unsigned long long)holding_tid, (unsigned long long)pid,
        (unsigned long long)pgid, first_join == 0 ? "true" : "false",
        (unsigned long long)caller[2], (unsigned long long)caller[3],
        (unsigned long long)entries[0].calls, (unsigned long long)entries[0].drops,
        (unsigned long long)entries[0].unused, (unsigned long long)word(original_context, 200),
        (unsigned long long)word(original_context, 208), (unsigned long long)word(original_context, 216),
        (unsigned long long)word(original_context, 224), (unsigned long long)word(original_context, 48));
    close(journal_fd);
    return 0;
}
