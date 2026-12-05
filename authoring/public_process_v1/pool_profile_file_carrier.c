// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Mechanical carrier for HIA-selected profile-file effects. It does not parse
// paths, select a file, compare a stamp/digest, decide a deadline, or freeze a pool.
#define _GNU_SOURCE
#include "pool_profile_file_carrier.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define HIA_INVALID UINT64_C(0xffffffff)
#define HIA_CALL UINT64_C(0xfffffff0)
#define HIA_GROW UINT64_C(0xffffffd0)
#define MAX_WORK (UINT64_C(256) << 20)
#define MAX_RESULT (UINT64_C(128) << 20)
#define ACTION 256
#define SHA_WORK 32832
#define SHA_WORK_BYTES 1184
#define CHILD_WORK 48000

struct mapping {
    unsigned char *base;
    unsigned char *data;
    size_t mapped;
    uint64_t capacity;
};
struct handle {
    uint64_t token;
    int fd;
};
struct file_context {
    struct mapping input, output, work;
    const struct hia_pool_file_images *images;
    const _Atomic uint64_t *stop;
    struct handle handles[4];
    uint64_t next_handle;
    uint64_t sequence;
    struct hia_pool_file_result counts;
#ifdef HIA_POOL_PROFILE_TEST
    hia_pool_file_observer observer;
    void *observer_context;
#endif
};

static uint64_t word(const void *raw) {
    uint64_t value;
    memcpy(&value, raw, sizeof(value));
    return value;
}
static uint64_t magic(const char value[8]) { return word(value); }
static void store_word(void *raw, uint64_t value) { memcpy(raw, &value, sizeof(value)); }
static uint64_t syscall_result(int64_t value) {
    return value < 0 ? (uint64_t)(-(int64_t)errno) : (uint64_t)value;
}
static int span(uint64_t capacity, uint64_t at, uint64_t size) {
    return at <= capacity && size <= capacity - at;
}
static void mapping_drop(struct mapping *value) {
    if (value->base != NULL) (void)munmap(value->base, value->mapped);
    memset(value, 0, sizeof(*value));
}
static int mapping_grow(struct mapping *value, uint64_t need, uint64_t maximum) {
    if (need <= value->capacity || need > maximum || need > SIZE_MAX) {
        errno = EINVAL;
        return -1;
    }
    long page_value = sysconf(_SC_PAGESIZE);
    if (page_value <= 0) { errno = EINVAL; return -1; }
    size_t page = (size_t)page_value;
    if ((size_t)need > SIZE_MAX - (page - 1)) { errno = EOVERFLOW; return -1; }
    size_t usable = ((size_t)need + page - 1) / page * page;
    if (usable > SIZE_MAX - 2 * page) { errno = EOVERFLOW; return -1; }
    size_t mapped = usable + 2 * page;
    unsigned char *base = mmap(NULL, mapped, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return -1;
    if (mprotect(base + page, usable, PROT_READ | PROT_WRITE) != 0) {
        int saved = errno;
        (void)munmap(base, mapped);
        errno = saved;
        return -1;
    }
    unsigned char *data = base + page + usable - (size_t)need;
    if (value->data != NULL) memcpy(data, value->data, (size_t)value->capacity);
    mapping_drop(value);
    value->base = base;
    value->data = data;
    value->mapped = mapped;
    value->capacity = need;
    return 0;
}
static int handle_fd(const struct file_context *ctx, uint64_t token) {
    for (size_t i = 0; i < 4; ++i) {
        if (ctx->handles[i].fd >= 0 && ctx->handles[i].token == token) {
            return ctx->handles[i].fd;
        }
    }
    errno = EBADF;
    return -1;
}
static uint64_t handle_take(struct file_context *ctx, int fd) {
    if (fd < 0) return syscall_result(-1);
    for (size_t i = 0; i < 4; ++i) {
        if (ctx->handles[i].fd < 0) {
            if (ctx->next_handle == UINT64_MAX) break;
            uint64_t token = ++ctx->next_handle;
            ctx->handles[i].fd = fd;
            ctx->handles[i].token = token;
            return token;
        }
    }
    (void)close(fd);
    return (uint64_t)(-(int64_t)EOVERFLOW);
}
static uint64_t handle_close(struct file_context *ctx, uint64_t token) {
    for (size_t i = 0; i < 4; ++i) {
        if (ctx->handles[i].fd >= 0 && ctx->handles[i].token == token) {
            int fd = ctx->handles[i].fd;
            ctx->handles[i].fd = -1;
            ctx->handles[i].token = 0;
            /* Linux close releases this original descriptor even on EINTR.
             * There is no retry against a possibly reused descriptor number. */
            return syscall_result(close(fd));
        }
    }
    return (uint64_t)(-(int64_t)EBADF);
}
static uint64_t live_handles(const struct file_context *ctx) {
    uint64_t count = 0;
    for (size_t i = 0; i < 4; ++i) if (ctx->handles[i].fd >= 0) ++count;
    return count;
}
static void context_drop(struct file_context *ctx) {
    for (size_t i = 0; i < 4; ++i) {
        if (ctx->handles[i].fd >= 0) {
            (void)close(ctx->handles[i].fd);
            ctx->handles[i].fd = -1;
        }
    }
    mapping_drop(&ctx->input);
    mapping_drop(&ctx->output);
    mapping_drop(&ctx->work);
}
static void stat_words(unsigned char *output, const struct stat *value) {
    uint64_t words[10] = {
        (uint64_t)value->st_dev, (uint64_t)value->st_ino,
        (uint64_t)value->st_uid, (uint64_t)value->st_mode,
        (uint64_t)value->st_nlink, (uint64_t)value->st_size,
        (uint64_t)value->st_mtim.tv_sec, (uint64_t)value->st_mtim.tv_nsec,
        (uint64_t)value->st_ctim.tv_sec, (uint64_t)value->st_ctim.tv_nsec,
    };
    memcpy(output, words, sizeof(words));
}

/* Return -1 only for a malformed private effect. OS errors are returned intact
 * in the acknowledged frame for the HIA owner to interpret. */
static int execute_effect(struct file_context *ctx) {
    if (ctx->work.capacity < 65536) { errno = EINVAL; return -1; }
    unsigned char *work = ctx->work.data;
    unsigned char *wire = work + ACTION;
    uint64_t frame[16];
    memcpy(frame, wire, sizeof(frame));
    if (frame[0] != magic("HPOFX001") || ctx->sequence == UINT64_MAX ||
        frame[1] != ctx->sequence + 1 || frame[1] == 0) {
        errno = EINVAL;
        return -1;
    }
    for (size_t i = 10; i < 16; ++i) if (frame[i] != 0) { errno = EINVAL; return -1; }
    if (!span(ctx->work.capacity, frame[6], frame[7]) ||
        !span(ctx->work.capacity, frame[8], frame[9])) {
        errno = EINVAL;
        return -1;
    }
#ifdef HIA_POOL_PROFILE_TEST
    if (ctx->observer != NULL) ctx->observer(ctx->observer_context, 0, frame, work, ctx->work.capacity);
    if (memcmp(frame, wire, sizeof(frame)) != 0) { errno = EINVAL; return -1; }
#endif
    uint64_t result = 0, extent = 0;
    int fd = -1;
    switch (frame[2]) {
        case 1: {
            if (frame[3] || frame[4] || frame[5] || frame[6] || frame[7] ||
                frame[8] != 8480 || frame[9] != 24) { errno = EINVAL; return -1; }
            struct timespec now;
            int rc = clock_gettime(CLOCK_MONOTONIC, &now);
            result = syscall_result(rc);
            ++ctx->counts.current_calls;
            if (rc == 0) {
                if (now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) {
                    result = (uint64_t)(-(int64_t)EOVERFLOW);
                } else {
                    __uint128_t nanos = (__uint128_t)(uint64_t)now.tv_sec * UINT64_C(1000000000) +
                                        (uint64_t)now.tv_nsec;
                    uint64_t values[3] = {
                        (uint64_t)nanos, (uint64_t)(nanos >> 64),
                        ctx->stop == NULL ? 0 : atomic_load_explicit(ctx->stop, memory_order_acquire),
                    };
                    memcpy(work + frame[8], values, sizeof(values));
                    extent = sizeof(values);
                }
            }
            break;
        }
        case 2:
            if (frame[3] || frame[4] || frame[5] || frame[6] || frame[7] || frame[8] || frame[9]) {
                errno = EINVAL; return -1;
            }
            result = handle_take(ctx, open("/", O_RDONLY | O_CLOEXEC));
            break;
        case 3:
            fd = handle_fd(ctx, frame[3]);
            if (fd < 0) return -1;
            if ((frame[4] != UINT64_C(657408) && frame[4] != UINT64_C(722944)) ||
                frame[5] || frame[6] != 49152 || frame[7] == 0 || frame[7] > 4097 ||
                frame[8] || frame[9] ||
                memchr(work + frame[6], 0, (size_t)frame[7]) != work + frame[6] + frame[7] - 1) {
                errno = EINVAL; return -1;
            }
            result = handle_take(ctx, openat(fd, (const char *)(work + frame[6]), (int)frame[4]));
            break;
        case 4:
            if (frame[4] || frame[5] || frame[6] || frame[7] || frame[8] || frame[9]) {
                errno = EINVAL; return -1;
            }
            result = handle_close(ctx, frame[3]);
            break;
        case 5: {
            fd = handle_fd(ctx, frame[3]);
            if (fd < 0) return -1;
            if (frame[4] || frame[5] || frame[6] || frame[7] || frame[8] != 8320 || frame[9] != 80) {
                errno = EINVAL; return -1;
            }
            struct stat info;
            int rc = fstat(fd, &info);
            result = syscall_result(rc);
            if (rc == 0) { stat_words(work + frame[8], &info); extent = 80; }
            break;
        }
        case 6:
            fd = handle_fd(ctx, frame[3]);
            if (fd < 0) return -1;
            if (frame[4] || frame[5] || frame[6] || frame[7] || frame[8] || frame[9]) {
                errno = EINVAL; return -1;
            }
            result = syscall_result(fgetxattr(fd, "security.capability", NULL, 0));
            break;
        case 7:
            if (frame[3] || frame[4] || frame[5] || frame[6] != 40000 ||
                frame[7] < 64 || frame[7] > 4160 || frame[8] != 45056 || frame[9] != 256) {
                errno = EINVAL; return -1;
            }
            result = ctx->images->policy(work + frame[6], frame[7], work + frame[8], frame[9],
                                         work + CHILD_WORK, 8);
            if (result <= frame[9]) extent = result;
            break;
        case 8:
            if (frame[3] || frame[4] > 2 || frame[5] || frame[6] != 16384 ||
                frame[7] == 0 || frame[7] > 16385 || frame[8] != 8448 || frame[9] != 32 ||
                work[16384] != frame[4]) {
                errno = EINVAL; return -1;
            }
            result = ctx->images->sha_stream(work + frame[6], frame[7], work + frame[8], frame[9],
                                             work + SHA_WORK, SHA_WORK_BYTES);
            ++ctx->counts.sha_calls;
            if (result <= frame[9]) extent = result;
            break;
        case 9: {
            fd = handle_fd(ctx, frame[3]);
            if (fd < 0) return -1;
            if (frame[4] || frame[5] || frame[6] || frame[7] ||
                frame[8] != 16385 || frame[9] == 0 || frame[9] > 16384) {
                errno = EINVAL; return -1;
            }
            ssize_t rc = read(fd, work + frame[8], (size_t)frame[9]);
            result = syscall_result(rc);
            ++ctx->counts.reads;
            if (rc >= 0) { extent = (uint64_t)rc; ctx->counts.bytes_read += extent; }
            break;
        }
        case 10:
            if (frame[3] || frame[4] || frame[5] || frame[6] != 40000 || frame[7] != 16 ||
                frame[8] != 55296 || frame[9] != 4096) { errno = EINVAL; return -1; }
            result = ctx->images->error_text(work + frame[6], frame[7], work + frame[8], frame[9],
                                            work + CHILD_WORK, 8);
            if (result <= frame[9]) extent = result;
            break;
        default:
            errno = EINVAL;
            return -1;
    }
    store_word(wire + 80, result);
    store_word(wire + 88, extent);
    store_word(wire, magic("HPOFA001"));
    ctx->sequence = frame[1];
    ++ctx->counts.effects;
#ifdef HIA_POOL_PROFILE_TEST
    if (ctx->observer != NULL) ctx->observer(ctx->observer_context, 1,
        (const uint64_t *)(const void *)wire, work, ctx->work.capacity);
#endif
    return 0;
}

static int run_internal(const struct hia_pool_file_images *images,
    const void *request, uint64_t size, const _Atomic uint64_t *stop,
    struct hia_pool_file_result *output
#ifdef HIA_POOL_PROFILE_TEST
    , hia_pool_file_observer observer, void *observer_context
#endif
) {
    if (images == NULL || images->file == NULL || images->policy == NULL ||
        images->sha_stream == NULL || images->error_text == NULL || output == NULL ||
        request == NULL || size > (UINT64_C(128) << 20)) {
        errno = EINVAL; return -1;
    }
    memset(output, 0, sizeof(*output));
    struct file_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    for (size_t i = 0; i < 4; ++i) ctx.handles[i].fd = -1;
    ctx.images = images;
    ctx.stop = stop;
#ifdef HIA_POOL_PROFILE_TEST
    ctx.observer = observer;
    ctx.observer_context = observer_context;
#endif
    int rc = -1;
    if (mapping_grow(&ctx.input, size == 0 ? 1 : size, UINT64_C(128) << 20) != 0 ||
        mapping_grow(&ctx.output, 32, MAX_RESULT) != 0 ||
        mapping_grow(&ctx.work, 8, MAX_WORK) != 0) goto finish;
    if (size != 0) memcpy(ctx.input.data, request, (size_t)size);
    long page_value = sysconf(_SC_PAGESIZE);
    if (page_value <= 0) { errno = EINVAL; goto finish; }
    if (mprotect(ctx.input.base + page_value, ctx.input.mapped - 2 * (size_t)page_value, PROT_READ) != 0)
        goto finish;
    for (;;) {
        uint64_t result = images->file(ctx.input.data, size, ctx.output.data, ctx.output.capacity,
                                      ctx.work.data, ctx.work.capacity);
        if (result == HIA_CALL) {
            if (execute_effect(&ctx) != 0) goto finish;
            continue;
        }
        if (result == HIA_GROW) {
            if (ctx.output.capacity < 32 || word(ctx.output.data) != magic("HGRWS002") ||
                word(ctx.output.data + 24) != 0) { errno = EPROTO; goto finish; }
            uint64_t kind = word(ctx.output.data + 8);
            uint64_t need = word(ctx.output.data + 16);
            if (kind == 1) {
                if (mapping_grow(&ctx.work, need, MAX_WORK) != 0) goto finish;
            } else if (kind == 2) {
                if (mapping_grow(&ctx.output, need, MAX_RESULT) != 0) goto finish;
            } else { errno = EOVERFLOW; goto finish; }
            continue;
        }
        if (result < 176 || result > ctx.output.capacity || result >= UINT64_C(0xffff0000)) {
            errno = EPROTO; goto finish;
        }
        unsigned char *bytes = malloc((size_t)result);
        if (bytes == NULL) goto finish;
        memcpy(bytes, ctx.output.data, (size_t)result);
        ctx.counts.bytes = bytes;
        ctx.counts.extent = result;
        ctx.counts.live_handles_at_terminal = live_handles(&ctx);
        *output = ctx.counts;
        rc = 0;
        break;
    }
finish: {
    int saved = errno;
    context_drop(&ctx);
    errno = saved;
    return rc;
}
}

int hia_pool_profile_file_run(const struct hia_pool_file_images *images,
    const void *request, uint64_t size, const _Atomic uint64_t *stop,
    struct hia_pool_file_result *output) {
    return run_internal(images, request, size, stop, output
#ifdef HIA_POOL_PROFILE_TEST
        , NULL, NULL
#endif
    );
}
void hia_pool_profile_file_result_free(struct hia_pool_file_result *value) {
    if (value != NULL) {
        free(value->bytes);
        memset(value, 0, sizeof(*value));
    }
}
#ifdef HIA_POOL_PROFILE_TEST
int hia_pool_profile_file_run_observed(const struct hia_pool_file_images *images,
    const void *request, uint64_t size, const _Atomic uint64_t *stop,
    struct hia_pool_file_result *output, hia_pool_file_observer observer, void *observer_context) {
    return run_internal(images, request, size, stop, output, observer, observer_context);
}
#endif
