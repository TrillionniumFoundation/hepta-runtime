/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Private API observer only. All admission, process, pipe, cancellation,
 * original child cleanup and join effects remain in the linked HIA actor.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern intptr_t ssh_direct_start(void (*)(void *, const void *, size_t), void *);
extern intptr_t ssh_direct_submit(void *, const void *, size_t, const void *, size_t, const void *);
extern intptr_t ssh_direct_cancel(void *);
extern intptr_t ssh_direct_capture_result(void *, void *);
extern intptr_t ssh_direct_result(void *, void *);
extern intptr_t ssh_direct_request_release(void *);
extern intptr_t ssh_direct_freeze(void);
extern intptr_t ssh_direct_shutdown(void *);
extern intptr_t ssh_direct_join_result(void *);

struct entry {
    uint64_t calls, drops, unused, tid, refusal;
};
static struct entry entries[128];
static void *requests[128];
static unsigned journal_lock;
static int journal_fd;

static long raw3(long n, long a, long b, long c) {
    long result;
    __asm__ volatile("syscall" : "=a"(result) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return result;
}

static void fatal(void) {
    raw3(231, 76, 0, 0);
    __builtin_unreachable();
}

static void write_all(int fd, const void *raw, size_t length) {
    const unsigned char *p = raw;
    while (length) {
        long count = raw3(1, fd, (long)p, (long)length);
        if (count == -4) continue;
        if (count <= 0 || (size_t)count > length) fatal();
        p += count;
        length -= (size_t)count;
    }
}

static int read_all(void *raw, size_t length, int eof_allowed) {
    unsigned char *p = raw;
    size_t done = 0;
    while (done < length) {
        ssize_t count = read(0, p + done, length - done);
        if (count < 0 && errno == EINTR) continue;
        if (count == 0 && done == 0 && eof_allowed) return 0;
        if (count <= 0) fatal();
        done += (size_t)count;
    }
    return 1;
}

static void observe(void *opaque, const void *raw, size_t length) {
    (void)opaque;
    while (__atomic_exchange_n(&journal_lock, 1, __ATOMIC_ACQUIRE)) raw3(24, 0, 0, 0);
    write_all(journal_fd, &length, sizeof(length));
    write_all(journal_fd, raw, length);
    __atomic_store_n(&journal_lock, 0, __ATOMIC_RELEASE);
}

static intptr_t enter(void *opaque, void **guard) {
    struct entry *entry = opaque;
    __atomic_add_fetch(&entry->calls, 1, __ATOMIC_SEQ_CST);
    __atomic_store_n(&entry->tid, (uint64_t)raw3(186, 0, 0, 0), __ATOMIC_SEQ_CST);
    if (entry->refusal) return 13;
    *guard = entry;
    return 0;
}

static void release_guard(void *opaque) {
    struct entry *entry = opaque;
    __atomic_add_fetch(&entry->drops, 1, __ATOMIC_SEQ_CST);
}

static void drop_entry(void *opaque) {
    struct entry *entry = opaque;
    __atomic_add_fetch(&entry->unused, 1, __ATOMIC_SEQ_CST);
}

static uint64_t word(const void *p, size_t offset) {
    return __atomic_load_n((const uint64_t *)((const unsigned char *)p + offset), __ATOMIC_ACQUIRE);
}

int main(int argc, char **argv) {
    if (argc != 3) return 64;
    journal_fd = open(argv[1], O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (journal_fd < 0) return 65;
    int observer_on = strcmp(argv[2], "on") == 0;
    if (!observer_on && strcmp(argv[2], "off") != 0) return 64;
    intptr_t started = ssh_direct_start(observer_on ? observe : NULL, NULL);
    if (started <= 0) return 66;
    void *context = (void *)started;
    for (;;) {
        uint64_t size;
        if (!read_all(&size, sizeof(size), 1)) return 67;
        if (size < 64 || size > 64 * 1024 * 1024) return 68;
        uint64_t *input = malloc((size_t)size);
        if (!input) return 69;
        read_all(input, (size_t)size, 0);
        if (memcmp(input, "HSPFQ001", 8) || input[2] >= 128) return 70;
        uint64_t op = input[1], slot = input[2], result[64] = {0}, raw[12] = {0};
        intptr_t code = 0;
        void *request = requests[slot];
        if (op == 1) {
            if (request || size != 64 + input[6] + input[7] || input[5] > 3) return 71;
            struct entry *entry = &entries[slot];
            entry->refusal = (input[5] & 2) != 0;
            uint64_t options[8] = {input[3], input[4], 0, 0, 0, 0, 0, 0};
            if (input[5] & 1) {
                options[2] = (uint64_t)enter;
                options[3] = (uint64_t)entry;
                options[4] = (uint64_t)release_guard;
                options[5] = (uint64_t)drop_entry;
            }
            code = ssh_direct_submit(context, input + 8, (size_t)input[6],
                (unsigned char *)(input + 8) + input[6], (size_t)input[7], options);
            if (code <= 0) return 72;
            request = requests[slot] = (void *)code;
            code = 0;
        } else {
            if (size != 64) return 73;
            switch (op) {
            case 2: if (!request) return 73; code = ssh_direct_capture_result(request, raw); break;
            case 3: if (!request) return 73; code = ssh_direct_cancel(request); break;
            case 4: if (!request) return 73; code = ssh_direct_request_release(request); requests[slot] = request = NULL; break;
            case 5: if (!request) return 73; code = ssh_direct_result(request, raw); break;
            case 6: code = ssh_direct_freeze(); break;
            case 7: code = ssh_direct_shutdown(context); break;
            case 8: break;
            case 9: code = ssh_direct_join_result(context); if (code != 0) return 74; break;
            default: return 73;
            }
        }
        memcpy(result, "HSPFR001", 8);
        result[1] = sizeof(result);
        result[2] = op;
        result[3] = slot;
        result[4] = (uint64_t)code;
        result[5] = (uint64_t)context;
        result[6] = (uint64_t)request;
        memcpy(result + 8, raw, sizeof(raw));
        if (request) {
            result[20] = word(request, 80);
            result[21] = word(request, 496);
            result[22] = word(request, 240);
            result[23] = word(request, 280);
            result[24] = word(request, 336);
            result[25] = word(request, 24);
            result[38] = word(request, 4352 + 48);
            result[39] = word(request, 4352 + 56);
            result[40] = word(request, 4352 + 72);
            result[41] = word(request, 4352 + 80);
            result[42] = word(request, 4352 + 64);
            result[43] = word(request, 4352 + 192);
            result[44] = word(request, 4352 + 200);
            result[45] = word(request, 4352 + 96);
            result[46] = word(request, 4352 + 104);
        }
        result[26] = __atomic_load_n(&entries[slot].calls, __ATOMIC_SEQ_CST);
        result[27] = __atomic_load_n(&entries[slot].drops, __ATOMIC_SEQ_CST);
        result[28] = __atomic_load_n(&entries[slot].unused, __ATOMIC_SEQ_CST);
        result[29] = __atomic_load_n(&entries[slot].tid, __ATOMIC_SEQ_CST);
        result[30] = (uint64_t)getpid();
        result[31] = (uint64_t)getpgrp();
        result[32] = word(context, 200);
        result[33] = word(context, 208);
        result[34] = word(context, 216);
        result[35] = word(context, 224);
        result[36] = word(context, 112);
        result[37] = word(context, 160);
        result[47] = word(context, 152);
        result[48] = word(context, 48);
        result[49] = word(context, 120);
        if ((op == 2 || op == 5) && code == 0) {
            if (raw[7] > 8388608 || raw[9] > 8388608) return 75;
            result[1] += raw[7] + raw[9];
        }
        write_all(1, result + 1, 8);
        write_all(1, result, sizeof(result));
        if (result[1] > sizeof(result)) {
            write_all(1, (void *)raw[6], (size_t)raw[7]);
            write_all(1, (void *)raw[8], (size_t)raw[9]);
        }
        free(input);
        if (op == 9) {
            for (size_t i = 0; i < 128; ++i) if (requests[i]) return 77;
            close(journal_fd);
            return 0;
        }
    }
}
