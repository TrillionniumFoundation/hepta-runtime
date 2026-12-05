// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Descriptor effects only. The HIA owner selects the fixed path, walks its
// components, applies the original policy and compares the original stamps.
#define _GNU_SOURCE
#include "pool_system_resolution_carrier.h"
#include "statx_metadata_carrier.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define HIA_CALL UINT64_C(0xfffffff0)
#define HIA_GROW UINT64_C(0xffffffd0)
#define MAX_WORK (UINT64_C(16) << 20)
#define MAX_FRAME (UINT64_C(4) << 20)
#define ACTION 256

struct mapping {
    unsigned char *base;
    unsigned char *data;
    size_t mapped;
    uint64_t capacity;
};
struct handle { uint64_t token; int fd; };
struct resolution_context {
    struct mapping input, output, work;
    const struct hia_pool_resolution_images *images;
    struct hia_runtime_statx_cell *statx;
    struct handle handles[4];
    uint64_t next_handle, sequence;
    uint64_t child_work;
    struct hia_pool_resolution_result counts;
#ifdef HIA_POOL_SYSTEM_TEST
    hia_pool_resolution_observer observer;
    void *observer_context;
    const struct hia_pool_resolution_test_syscalls *syscalls;
    void *syscall_context;
#endif
};
static uint64_t word(const void *raw) {
    uint64_t value;
    memcpy(&value, raw, sizeof(value));
    return value;
}
static void put(void *raw, uint64_t value) { memcpy(raw, &value, sizeof(value)); }
static uint64_t magic(const char raw[8]) { return word(raw); }
static uint64_t os_result(int64_t result) {
    return result < 0 ? (uint64_t)(-(int64_t)errno) : (uint64_t)result;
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
        errno = EINVAL; return -1;
    }
    long raw_page = sysconf(_SC_PAGESIZE);
    if (raw_page <= 0) { errno = EINVAL; return -1; }
    size_t page = (size_t)raw_page;
    if (need > SIZE_MAX - page + 1) { errno = EOVERFLOW; return -1; }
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
static int handle_fd(const struct resolution_context *ctx, uint64_t token) {
    for (size_t i = 0; i < 4; ++i) {
        if (ctx->handles[i].fd >= 0 && ctx->handles[i].token == token) return ctx->handles[i].fd;
    }
    errno = EBADF;
    return -1;
}
static uint64_t handle_take(struct resolution_context *ctx, int fd) {
    if (fd < 0) return os_result(-1);
    for (size_t i = 0; i < 4; ++i) {
        if (ctx->handles[i].fd < 0 && ctx->next_handle < UINT64_MAX - 4095) {
            uint64_t token = ++ctx->next_handle;
            ctx->handles[i] = (struct handle){token, fd};
            return token;
        }
    }
    (void)close(fd);
    return (uint64_t)(-(int64_t)EOVERFLOW);
}
static uint64_t handle_close(struct resolution_context *ctx, uint64_t token) {
    for (size_t i = 0; i < 4; ++i) {
        if (ctx->handles[i].fd >= 0 && ctx->handles[i].token == token) {
            int fd = ctx->handles[i].fd;
            ctx->handles[i] = (struct handle){0, -1};
            /* On Linux the original descriptor is released even if close
             * reports EINTR. Never retry against a reused descriptor number. */
            return os_result(close(fd));
        }
    }
    return (uint64_t)(-(int64_t)EBADF);
}
static uint64_t live_handles(const struct resolution_context *ctx) {
    uint64_t count = 0;
    for (size_t i = 0; i < 4; ++i) if (ctx->handles[i].fd >= 0) ++count;
    return count;
}
static void context_drop(struct resolution_context *ctx) {
    for (size_t i = 0; i < 4; ++i) {
        if (ctx->handles[i].fd >= 0) (void)close(ctx->handles[i].fd);
    }
    mapping_drop(&ctx->input);
    mapping_drop(&ctx->output);
    mapping_drop(&ctx->work);
}
static int effect(struct resolution_context *ctx) {
    if (ctx->work.capacity < 512) { errno = EINVAL; return -1; }
    unsigned char *work = ctx->work.data;
    unsigned char *wire = work + ACTION;
    uint64_t f[16];
    memcpy(f, wire, sizeof(f));
    if (f[0] != magic("HPOSX001") || ctx->sequence == UINT64_MAX || f[1] != ctx->sequence + 1) {
        errno = EINVAL; return -1;
    }
    for (size_t i = 10; i < 16; ++i) if (f[i] != 0) { errno = EINVAL; return -1; }
    if (!span(ctx->work.capacity, f[6], f[7]) || !span(ctx->work.capacity, f[8], f[9])) {
        errno = EINVAL; return -1;
    }
#ifdef HIA_POOL_SYSTEM_TEST
    if (ctx->observer != NULL) ctx->observer(ctx->observer_context, 0, f, work, ctx->work.capacity);
    if (memcmp(f, wire, sizeof(f)) != 0) { errno = EINVAL; return -1; }
#endif
    uint64_t result = 0, extent = 0;
    int fd = -1;
    switch (f[2]) {
        case 1: {
            if (f[3] || f[4] || f[5] || f[6] || f[7] || f[8] || f[9]) {
                errno = EINVAL; return -1;
            }
            /* std::fs::File::open retries this open on EINTR. The original
             * explicit libc::openat calls below do not have that retry. */
            int opened;
            do { opened = open("/", O_RDONLY | O_CLOEXEC); } while (opened < 0 && errno == EINTR);
            result = handle_take(ctx, opened);
            ++ctx->counts.opens;
            break;
        }
        case 2: {
            fd = handle_fd(ctx, f[3]);
            if (fd < 0) return -1;
            if ((f[4] != UINT64_C(2752512) && f[4] != UINT64_C(722944)) || f[5] ||
                f[7] == 0 || f[7] > 4097 || f[8] || f[9] ||
                memchr(work + f[6], 0, (size_t)f[7]) != work + f[6] + f[7] - 1) {
                errno = EINVAL; return -1;
            }
            int opened;
#ifdef HIA_POOL_SYSTEM_TEST
            if (ctx->syscalls != NULL && ctx->syscalls->openat_call != NULL) {
                opened = ctx->syscalls->openat_call(ctx->syscall_context, fd,
                    (const char *)(work + f[6]), (int)f[4]);
            } else
#endif
            { opened = openat(fd, (const char *)(work + f[6]), (int)f[4]); }
            result = handle_take(ctx, opened);
            ++ctx->counts.opens;
            break;
        }
        case 3:
            if (f[4] || f[5] || f[6] || f[7] || f[8] || f[9]) { errno = EINVAL; return -1; }
            result = handle_close(ctx, f[3]);
            ++ctx->counts.closes;
            break;
        case 4: {
            fd = handle_fd(ctx, f[3]);
            if (fd < 0) return -1;
            if (f[4] || f[5] || f[6] || f[7] || f[9] != 224) { errno = EINVAL; return -1; }
            result = runtime_statx_metadata(ctx->images->metadata, ctx->statx, 0, fd,
                NULL, 0, work + f[8], f[9]);
            if (result == 224) extent = 224;
            ++ctx->counts.stats;
            break;
        }
        case 5: {
            fd = handle_fd(ctx, f[3]);
            if (fd < 0) return -1;
            if (f[4] || f[5] || f[6] || f[7] || f[9] != 4097) { errno = EINVAL; return -1; }
            ssize_t rc;
#ifdef HIA_POOL_SYSTEM_TEST
            if (ctx->syscalls != NULL && ctx->syscalls->readlinkat_call != NULL) {
                rc = ctx->syscalls->readlinkat_call(ctx->syscall_context, fd, "",
                    (char *)(work + f[8]), (size_t)f[9]);
            } else
#endif
            { rc = readlinkat(fd, "", (char *)(work + f[8]), (size_t)f[9]); }
            result = os_result(rc);
            if (rc >= 0) {
                if ((uint64_t)rc > f[9]) { errno = EPROTO; return -1; }
                extent = (uint64_t)rc;
            }
            ++ctx->counts.readlinks;
            break;
        }
        case 6:
            if (f[3] || f[4] || f[5] || f[7] < 64 || f[7] > 64 + 33792 || f[9] != 256) {
                errno = EINVAL; return -1;
            }
            ctx->child_work = 0;
            result = ctx->images->policy(work + f[6], f[7], work + f[8], f[9],
                                         &ctx->child_work, sizeof(ctx->child_work));
            if (result <= f[9]) extent = result;
            break;
        case 7:
            if (f[3] || f[4] || f[5] || f[7] != 16 || f[9] != 4096) { errno = EINVAL; return -1; }
            ctx->child_work = 0;
            result = ctx->images->error_text(work + f[6], f[7], work + f[8], f[9],
                                            &ctx->child_work, sizeof(ctx->child_work));
            if (result <= f[9]) extent = result;
            break;
        default:
            errno = EINVAL;
            return -1;
    }
    put(wire + 80, result);
    put(wire + 88, extent);
    put(wire, magic("HPOSA001"));
    ctx->sequence = f[1];
    ++ctx->counts.effects;
#ifdef HIA_POOL_SYSTEM_TEST
    if (ctx->observer != NULL) ctx->observer(ctx->observer_context, 1,
        (const uint64_t *)(const void *)wire, work, ctx->work.capacity);
#endif
    return 0;
}
static int run(const struct hia_pool_resolution_images *images, struct hia_runtime_statx_cell *statx,
    const void *request,
    uint64_t size, struct hia_pool_resolution_result *output
#ifdef HIA_POOL_SYSTEM_TEST
    , hia_pool_resolution_observer observer, void *observer_context,
    const struct hia_pool_resolution_test_syscalls *syscalls, void *syscall_context
#endif
) {
    if (images == NULL || images->resolution == NULL || images->policy == NULL ||
        images->error_text == NULL || images->metadata == NULL || statx != hia_runtime_statx_global() ||
        request == NULL || output == NULL || size > MAX_FRAME) {
        errno = EINVAL; return -1;
    }
    memset(output, 0, sizeof(*output));
    struct resolution_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    for (size_t i = 0; i < 4; ++i) ctx.handles[i].fd = -1;
    ctx.images = images;
    ctx.statx = statx;
#ifdef HIA_POOL_SYSTEM_TEST
    ctx.observer = observer;
    ctx.observer_context = observer_context;
    ctx.syscalls = syscalls;
    ctx.syscall_context = syscall_context;
#endif
    int rc = -1;
    if (mapping_grow(&ctx.input, size == 0 ? 1 : size, MAX_FRAME) != 0 ||
        mapping_grow(&ctx.output, 32, MAX_FRAME) != 0 || mapping_grow(&ctx.work, 8, MAX_WORK) != 0)
        goto done;
    if (size != 0) memcpy(ctx.input.data, request, (size_t)size);
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) { errno = EINVAL; goto done; }
    if (mprotect(ctx.input.base + page, ctx.input.mapped - 2 * (size_t)page, PROT_READ) != 0) goto done;
    for (;;) {
        uint64_t result = images->resolution(ctx.input.data, size, ctx.output.data, ctx.output.capacity,
                                            ctx.work.data, ctx.work.capacity);
        if (result == HIA_CALL) {
            if (effect(&ctx) != 0) goto done;
            continue;
        }
        if (result == HIA_GROW) {
            if (ctx.output.capacity < 32 || word(ctx.output.data) != magic("HGRWS002") ||
                word(ctx.output.data + 24) != 0) { errno = EPROTO; goto done; }
            uint64_t kind = word(ctx.output.data + 8), need = word(ctx.output.data + 16);
            if (kind == 1) {
                if (mapping_grow(&ctx.work, need, MAX_WORK) != 0) goto done;
            } else if (kind == 2) {
                if (mapping_grow(&ctx.output, need, MAX_FRAME) != 0) goto done;
            } else { errno = EPROTO; goto done; }
            continue;
        }
        if (result < 64 || result > ctx.output.capacity || result >= UINT64_C(0xffff0000)) {
            errno = EPROTO; goto done;
        }
        unsigned char *bytes = malloc((size_t)result);
        if (bytes == NULL) goto done;
        memcpy(bytes, ctx.output.data, (size_t)result);
        ctx.counts.bytes = bytes;
        ctx.counts.extent = result;
        ctx.counts.live_handles_at_terminal = live_handles(&ctx);
        *output = ctx.counts;
        rc = 0;
        break;
    }
done: {
    int saved = errno;
    context_drop(&ctx);
    errno = saved;
    return rc;
}
}
int hia_pool_system_resolution_run(const struct hia_pool_resolution_images *images,
    struct hia_runtime_statx_cell *statx, const void *request, uint64_t size,
    struct hia_pool_resolution_result *output) {
    return run(images, statx, request, size, output
#ifdef HIA_POOL_SYSTEM_TEST
        , NULL, NULL, NULL, NULL
#endif
    );
}
void hia_pool_system_resolution_result_free(struct hia_pool_resolution_result *value) {
    if (value != NULL) { free(value->bytes); memset(value, 0, sizeof(*value)); }
}
#ifdef HIA_POOL_SYSTEM_TEST
int hia_pool_system_resolution_run_observed(const struct hia_pool_resolution_images *images,
    struct hia_runtime_statx_cell *statx, const void *request, uint64_t size,
    struct hia_pool_resolution_result *output,
    hia_pool_resolution_observer observer, void *observer_context,
    const struct hia_pool_resolution_test_syscalls *syscalls, void *syscall_context) {
    return run(images, statx, request, size, output, observer, observer_context, syscalls, syscall_context);
}
#endif
