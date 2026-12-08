/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * Observation and actual scheduling barriers only. No HIA workspace write,
 * child cleanup, effect acknowledgement or result fabrication occurs here.
 */
#define main retained_api_fixture_main
#include "actor_fixture.c"
#undef main
#include "capability.h"
#include <pthread.h>
#include <time.h>

static void *context, *cancellation;
static uint64_t options[8], original_deadline, initial[12], held_view[12], final_view[12];
static unsigned held, resume_original;
static int mode;
static uint64_t holding_tid;
static intptr_t submitted, cancel_result;
static unsigned char frame[512];
static size_t frame_size;
static intptr_t racers[32];

static uint64_t now_ns(void) {
    struct timespec value;
    if (raw3(228, CLOCK_MONOTONIC, (long)&value, 0)) fatal();
    return (uint64_t)value.tv_sec * UINT64_C(1000000000) + (uint64_t)value.tv_nsec;
}

static void barrier(void) {
    if (__atomic_exchange_n(&held, 1, __ATOMIC_ACQ_REL)) return;
    holding_tid = (uint64_t)raw3(186, 0, 0, 0);
    const struct timespec tick = {0, 1000000};
    uint64_t deadline = now_ns() + UINT64_C(5000000000);
    while (!__atomic_load_n(&resume_original, __ATOMIC_ACQUIRE)) {
        if (now_ns() >= deadline) fatal();
        raw3(35, (long)&tick, 0, 0);
    }
}

static void wait_held(void) {
    uint64_t deadline = now_ns() + UINT64_C(5000000000);
    while (!__atomic_load_n(&held, __ATOMIC_ACQUIRE)) {
        if (now_ns() >= deadline) fatal();
        usleep(1000);
    }
}

static void observe_and_hold(void *opaque, const void *raw, size_t size) {
    observe(opaque, raw, size);
    uint64_t policy = word(raw, 48), op = word(raw, 136);
    if ((mode == 2 && policy == 1 && op == 2) ||
        (mode == 4 && policy == 3 && op == 8) ||
        ((mode == 5 || mode == 6) && policy == 1 && op == 1)) barrier();
}

static intptr_t enter_and_hold(void *opaque, void **guard) {
    intptr_t result = enter(opaque, guard);
    if (mode == 3 || mode == 9 || mode == 10) barrier();
    return result;
}

static void make_command(void) {
    uint64_t *header = (uint64_t *)frame;
    const char *program = "/bin/sleep";
    const char *values[] = {"sleep", "30", "PATH=/usr/bin:/bin"};
    memcpy(frame, "HSDCMD01", 8);
    header[1] = strlen(program); header[2] = 2; header[3] = 1; header[4] = 7;
    size_t at = 64;
    memcpy(frame + at, program, strlen(program) + 1); at += strlen(program) + 1;
    for (size_t i = 0; i < 3; ++i) {
        uint64_t n = strlen(values[i]); memcpy(frame + at, &n, 8); at += 8;
        memcpy(frame + at, values[i], (size_t)n + 1); at += (size_t)n + 1;
    }
    header[5] = at; frame_size = at;
}

static void *submit_thread(void *unused) {
    (void)unused;
    submitted = ssh_direct_submit_with_cancellation(context, frame, frame_size, NULL, 0, options);
    return NULL;
}

static void *cancel_thread(void *unused) {
    (void)unused;
    cancel_result = ssh_direct_cancellation_cancel(cancellation);
    return NULL;
}

static void *race_thread(void *opaque) {
    size_t i = (size_t)opaque;
    uint64_t local[8]; memcpy(local, options, sizeof(local));
    local[3] = (uint64_t)&entries[i];
    racers[i] = ssh_direct_submit_with_cancellation(context, frame, frame_size, NULL, 0, local);
    return NULL;
}

static intptr_t joined(void) {
    intptr_t code;
    uint64_t deadline = now_ns() + UINT64_C(5000000000);
    while ((code = ssh_direct_shutdown(context)) == 1) {
        if (now_ns() >= deadline) fatal();
        usleep(1000);
    }
    return code;
}

static void wait_owner(void *request, uint64_t owner[12]) {
    uint64_t deadline = now_ns() + UINT64_C(5000000000);
    intptr_t code;
    while ((code = ssh_direct_result(request, owner)) == 1) {
        if (now_ns() >= deadline) fatal();
        usleep(1000);
    }
    if (code != 0 || owner[2] != 1) fatal();
}

int main(int argc, char **argv) {
    if (argc != 3) return 64;
    mode = atoi(argv[2]); if (mode < 1 || mode > 15) return 64;
    journal_fd = open(argv[1], O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (journal_fd < 0) return 65;
    intptr_t started = ssh_direct_start(observe_and_hold, NULL);
    if (started <= 0) return 66;
    context = (void *)started; make_command();
    original_deadline = now_ns() + (mode == 7 ? UINT64_C(20000000) : UINT64_C(20000000000));
    uint64_t fresh[8] = {original_deadline, mode == 12 ? 1 : 0,
        (uint64_t)enter_and_hold, (uint64_t)&entries[0], (uint64_t)release_guard,
        (uint64_t)drop_entry, 0, 0};
    if (mode == 13) for (unsigned i = 2; i < 6; ++i) fresh[i] = 0;
    unsigned invalid_refusals = 0, duplicate_refusals = 0, cap_early_released = 0;
    intptr_t first_join = -1;
    if (mode == 14) {
        fresh[6] = 1;
        if (ssh_direct_cancellation_new(context, fresh) != -22) return 67;
        fresh[6] = 0; fresh[7] = 1;
        if (ssh_direct_cancellation_new(context, fresh) != -22 ||
            ssh_direct_cancellation_new(context, NULL) != -22 ||
            ssh_direct_cancellation_cancel(NULL) != -22 ||
            ssh_direct_cancellation_retain(NULL) != -22 ||
            ssh_direct_cancellation_release(NULL) != -22) return 67;
        fresh[7] = 0; invalid_refusals = 6;
    }
    intptr_t created = ssh_direct_cancellation_new(context, fresh);
    if (created <= 0) return 68;
    cancellation = (void *)created;
    if (ssh_direct_cancellation_view(cancellation, initial) != 0 ||
        memcmp(initial, "HSCNCR01", 8) || initial[2] != (uint64_t)context ||
        initial[3] != (uint64_t)cancellation || initial[4] || initial[5] != 1 ||
        initial[6] || initial[7] || initial[8] != fresh[0] || initial[9] != fresh[1]) return 69;
    memcpy(options, fresh, sizeof(options)); options[6] = (uint64_t)cancellation; options[7] = initial[1];
    if (mode == 8) {
        const unsigned indices[] = {0, 1, 7};
        for (size_t i = 0; i < sizeof(indices) / sizeof(indices[0]); ++i) {
            unsigned at = indices[i]; uint64_t saved = options[at]; options[at] ^= 1;
            if (ssh_direct_submit_with_cancellation(context, frame, frame_size, NULL, 0, options) != -22) return 70;
            options[at] = saved; ++invalid_refusals;
        }
        uint64_t saved = options[2]; options[2] = 0;
        if (ssh_direct_submit_with_cancellation(context, frame, frame_size, NULL, 0, options) != -22) return 70;
        options[2] = saved; ++invalid_refusals;
        if (ssh_direct_submit(context, frame, frame_size, NULL, 0, options) != -22) return 70;
        ++invalid_refusals;
        if (word(context, 200) || word(cancellation, 32) || word(cancellation, 24) != 1 ||
            entries[0].calls || entries[0].drops || entries[0].unused) return 70;
    }
    if (mode == 11) {
        if (ssh_direct_cancellation_retain(cancellation) != 0 || word(cancellation, 24) != 2 ||
            ssh_direct_cancellation_release(cancellation) != 0 || word(cancellation, 24) != 1) return 71;
    }
    if (mode == 7) {
        while (now_ns() <= original_deadline) usleep(1000);
    } else if (mode == 1 || mode == 8 || mode == 11 || mode == 12 || mode == 13 || mode == 14 || mode == 15) {
        if (ssh_direct_cancellation_cancel(cancellation) != 0) return 71;
        if (word(context, 200) || word(context, 216) || word(cancellation, 32)) return 71;
    }
    pthread_t actor;
    if (mode == 2) {
        if (pthread_create(&actor, NULL, cancel_thread, NULL)) return 72;
        wait_held();
        if (ssh_direct_cancellation_view(cancellation, held_view) || held_view[6] != HIA_ORIGINAL_CANCELLED || held_view[7]) return 72;
    }
    if (mode == 5 || mode == 6) {
        if (pthread_create(&actor, NULL, submit_thread, NULL)) return 72;
        wait_held();
        if (ssh_direct_cancellation_cancel(cancellation)) return 72;
        if (mode == 6) {
            if (ssh_direct_freeze()) return 72;
            first_join = joined(); if (first_join != 0) return 72;
        }
        if (ssh_direct_cancellation_view(cancellation, held_view) || held_view[7] != 1 ||
            !held_view[4] || word(context, 200)) return 72;
        __atomic_store_n(&resume_original, 1, __ATOMIC_RELEASE);
        if (pthread_join(actor, NULL)) return 72;
    } else if (mode == 15) {
        pthread_t many[32];
        for (size_t i = 0; i < 32; ++i) if (pthread_create(&many[i], NULL, race_thread, (void *)i)) return 72;
        for (size_t i = 0; i < 32; ++i) if (pthread_join(many[i], NULL)) return 72;
        unsigned winners = 0;
        for (size_t i = 0; i < 32; ++i) {
            if (racers[i] > 0) { ++winners; submitted = racers[i]; }
            else if (racers[i] == -16) ++duplicate_refusals;
            else return 72;
        }
        if (winners != 1 || duplicate_refusals != 31) return 72;
    } else {
        submitted = ssh_direct_submit_with_cancellation(context, frame, frame_size, NULL, 0, options);
    }
    if (submitted <= 0) return 73;
    void *request = (void *)submitted;
    if (word(request, 504) != (uint64_t)cancellation || word(request, 16) != initial[1] ||
        word(request, 224) != initial[8] || word(request, 232) != initial[9] ||
        word(request, 4096) || word(request, 512)) return 73;
    if (mode == 3 || mode == 4 || mode == 9 || mode == 10) {
        wait_held();
        if (mode == 9) {
            uint64_t local[8]; memcpy(local, options, sizeof(local)); local[3] = (uint64_t)&entries[1];
            if (ssh_direct_submit_with_cancellation(context, frame, frame_size, NULL, 0, local) != -16 ||
                entries[1].calls || entries[1].drops || entries[1].unused) return 74;
            duplicate_refusals = 1;
        }
        if (mode == 10) {
            if (ssh_direct_cancellation_release(cancellation) || word(cancellation, 24) != 1) return 74;
            cap_early_released = 1;
            if (ssh_direct_cancel(request)) return 74;
        } else if (ssh_direct_cancellation_cancel(cancellation)) return 74;
        if (ssh_direct_cancellation_view(cancellation, held_view) || held_view[7] != 1 ||
            held_view[6] != (uint64_t)(mode == 4 ? HIA_ORIGINAL_CANCELLED : HIA_ORIGINAL_COMMITTED)) return 74;
        __atomic_store_n(&resume_original, 1, __ATOMIC_RELEASE);
    }
    uint64_t owner[12] = {0}, caller[12] = {0};
    wait_owner(request, owner);
    if (mode == 2) {
        if (word(cancellation, 4096 + 32) || word(request, 80)) return 75;
        __atomic_store_n(&resume_original, 1, __ATOMIC_RELEASE);
        if (pthread_join(actor, NULL) || cancel_result) return 75;
    }
    if (ssh_direct_capture_result(request, caller) || caller[2] != 1 || caller[5] || caller[6] ||
        caller[7] || caller[8] || caller[9]) return 76;
    uint64_t pid = word(request, 80), pgid = word(request, 496);
    unsigned spawned = mode == 3 || mode == 9 || mode == 10;
    if ((pid != 0) != spawned || (spawned && pgid != pid)) return 77;
    uint64_t called = 0, dropped = 0, unused = 0;
    for (size_t i = 0; i < 32; ++i) {called += entries[i].calls; dropped += entries[i].drops; unused += entries[i].unused;}
    if (called != spawned || dropped != spawned || unused != (uint64_t)(!spawned && mode != 13)) return 77;
    if (ssh_direct_cancellation_view(cancellation, final_view) || final_view[4] != (uint64_t)request ||
        final_view[7] != 1 || final_view[8] != initial[8] || final_view[9] != initial[9]) return 78;
    if (ssh_direct_request_release(request) < 0) return 79;
    if (!cap_early_released) {
        if (ssh_direct_cancellation_view(cancellation, held_view) || held_view[4] != (uint64_t)request ||
            ssh_direct_cancellation_release(cancellation)) return 79;
    }
    if (ssh_direct_freeze() || joined() || ssh_direct_join_result(context) ||
        word(context, 112) || word(context, 48) || word(context, 200) != 1 || word(context, 208) != 1 ||
        word(context, 216) != spawned || word(context, 224) != spawned ||
        word(context, 3072) != 1 || word(context, 3080) != 1) return 80;
    printf("{\"mode\":%d,\"pid\":%ld,\"context\":%llu,\"cancellation\":%llu,\"request\":%llu,"
        "\"generation\":%llu,\"deadline_low\":%llu,\"deadline_high\":%llu,\"holding_tid\":%llu,"
        "\"original_pid\":%llu,\"original_pgid\":%llu,\"entry_calls\":%llu,\"guard_drops\":%llu,"
        "\"unused_entry_drops\":%llu,\"invalid_refusals\":%u,\"duplicate_refusals\":%u,"
        "\"caller_reference_released_early\":%u,\"owner_joined_before_submit_return\":%s,"
        "\"caller_kind\":%llu,\"caller_reason\":%llu,\"owner_kind\":%llu,\"owner_reason\":%llu,"
        "\"allocated\":%llu,\"freed\":%llu,\"spawned\":%llu,\"reaped\":%llu,"
        "\"cancellations_allocated\":%llu,\"cancellations_freed\":%llu,\"owner_clear_tid\":%llu}\n",
        mode, (long)getpid(), (unsigned long long)context, (unsigned long long)cancellation,
        (unsigned long long)request, (unsigned long long)initial[1], (unsigned long long)initial[8],
        (unsigned long long)initial[9], (unsigned long long)holding_tid, (unsigned long long)pid,
        (unsigned long long)pgid, (unsigned long long)called, (unsigned long long)dropped,
        (unsigned long long)unused, invalid_refusals, duplicate_refusals, cap_early_released,
        first_join == 0 ? "true" : "false", (unsigned long long)caller[2], (unsigned long long)caller[3],
        (unsigned long long)owner[2], (unsigned long long)owner[3],
        (unsigned long long)word(context,200), (unsigned long long)word(context,208),
        (unsigned long long)word(context,216), (unsigned long long)word(context,224),
        (unsigned long long)word(context,3072), (unsigned long long)word(context,3080),
        (unsigned long long)word(context,48));
    close(journal_fd); return 0;
}
