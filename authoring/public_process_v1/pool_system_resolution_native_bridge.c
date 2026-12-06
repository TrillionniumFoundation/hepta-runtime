// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Seven original HIA-selected descriptor actions. No resolution policy here.
#include "pool_system_resolution_native_bridge.h"

struct resolution_handle { uint64_t token; int fd; };
struct resolution_native {
    struct pool_map input, output, work;
    const struct pool_resolution_native_images *images;
    struct hia_runtime_statx_native_anchor *anchor;
    struct resolution_handle handles[4];
    uint64_t next_handle, sequence, child_work;
    struct pool_native_result counts;
#ifdef HIA_POOL_RESOLUTION_NATIVE_OBSERVED
    pool_resolution_native_observer observer;
    void *observer_context;
    const struct pool_resolution_native_syscalls *syscalls;
    void *syscall_context;
#endif
};
static int resolution_fd(struct resolution_native *ctx, uint64_t token) {
    for (unsigned i = 0; i < 4; ++i)
        if (ctx->handles[i].fd >= 0 && ctx->handles[i].token == token) return ctx->handles[i].fd;
    return -1;
}
static uint64_t resolution_take(struct resolution_native *ctx, long fd) {
    if (fd < 0) return (uint64_t)fd;
    if ((uint64_t)fd <= UINT64_C(2147483647)) {
        for (unsigned i = 0; i < 4; ++i) {
            if (ctx->handles[i].fd < 0 && ctx->next_handle < UINT64_MAX - 4095) {
                uint64_t token = ++ctx->next_handle;
                ctx->handles[i] = (struct resolution_handle){token, (int)fd};
                return token;
            }
        }
    }
    (void)pc_syscall(3, fd, 0, 0, 0, 0, 0);
    return (uint64_t)-75;
}
static uint64_t resolution_close(struct resolution_native *ctx, uint64_t token) {
    for (unsigned i = 0; i < 4; ++i) {
        if (ctx->handles[i].fd >= 0 && ctx->handles[i].token == token) {
            int fd = ctx->handles[i].fd;
            ctx->handles[i] = (struct resolution_handle){0, -1};
            return (uint64_t)pc_syscall(3, fd, 0, 0, 0, 0, 0);
        }
    }
    return (uint64_t)-9;
}
static void resolution_drop(struct resolution_native *ctx) {
    for (unsigned i = 0; i < 4; ++i) {
        if (ctx->handles[i].fd >= 0) {
            int fd = ctx->handles[i].fd;
            ctx->handles[i] = (struct resolution_handle){0, -1};
            (void)pc_syscall(3, fd, 0, 0, 0, 0, 0);
        }
    }
    pc_map_drop(&ctx->input);
    pc_map_drop(&ctx->output);
    pc_map_drop(&ctx->work);
}
static uint64_t resolution_effect(struct resolution_native *ctx) {
    if (ctx->work.capacity < 512) return POOL_INVALID;
    unsigned char *work = ctx->work.data, *wire = work + 256;
    uint64_t f[16];
    pc_copy(f, wire, sizeof(f));
    if (f[0] != UINT64_C(0x31303058534f5048) || ctx->sequence == UINT64_MAX || f[1] != ctx->sequence + 1)
        return POOL_INVALID;
    for (unsigned i = 10; i < 16; ++i) if (f[i]) return POOL_INVALID;
    if (!pc_span(ctx->work.capacity, f[6], f[7]) || !pc_span(ctx->work.capacity, f[8], f[9])) return POOL_INVALID;
#ifdef HIA_POOL_RESOLUTION_NATIVE_OBSERVED
    if (ctx->observer) ctx->observer(ctx->observer_context, 0, f, work, ctx->work.capacity);
    if (!pc_equal(f, wire, sizeof(f))) return POOL_INVALID;
#endif
    uint64_t result = 0, extent = 0;
    int fd;
    switch (f[2]) {
        case 1: {
            if (f[3] || f[4] || f[5] || f[6] || f[7] || f[8] || f[9]) return POOL_INVALID;
            const char root[2] = {'/', 0};
            long opened;
            do { opened = pc_syscall(257, -100, (long)root, 524288, 0, 0, 0); } while (opened == -4);
            result = resolution_take(ctx, opened);
            ++ctx->counts.reads;
            break;
        }
        case 2: {
            fd = resolution_fd(ctx, f[3]);
            if (fd < 0 || (f[4] != 2752512 && f[4] != 722944) || f[5] || f[7] == 0 || f[7] > 4097 ||
                f[8] || f[9] || !pc_cstring(work + f[6], f[7])) return POOL_INVALID;
            long opened;
#ifdef HIA_POOL_RESOLUTION_NATIVE_OBSERVED
            if (ctx->syscalls && ctx->syscalls->openat_call)
                opened = ctx->syscalls->openat_call(ctx->syscall_context, fd, (const char *)(work + f[6]), (int)f[4]);
            else
#endif
                opened = pc_syscall(257, fd, (long)(work + f[6]), (long)f[4], 0, 0, 0);
            result = resolution_take(ctx, opened);
            ++ctx->counts.reads;
            break;
        }
        case 3:
            if (f[4] || f[5] || f[6] || f[7] || f[8] || f[9]) return POOL_INVALID;
            result = resolution_close(ctx, f[3]);
            ++ctx->counts.current_calls;
            break;
        case 4:
            fd = resolution_fd(ctx, f[3]);
            if (fd < 0 || f[4] || f[5] || f[6] || f[7] || f[9] != 224) return POOL_INVALID;
            result = runtime_statx_metadata_native(ctx->images->metadata, ctx->anchor, 0, fd,
                NULL, 0, work + f[8], f[9]);
            if (!pc_metadata_frame((const uint64_t *)(const void *)(work + f[8]), result)) return POOL_INVALID;
            extent = 224;
            ++ctx->counts.bytes_read;
            break;
        case 5: {
            fd = resolution_fd(ctx, f[3]);
            if (fd < 0 || f[4] || f[5] || f[6] || f[7] || f[9] != 4097) return POOL_INVALID;
            const char empty[1] = {0};
            long rc;
#ifdef HIA_POOL_RESOLUTION_NATIVE_OBSERVED
            if (ctx->syscalls && ctx->syscalls->readlinkat_call)
                rc = ctx->syscalls->readlinkat_call(ctx->syscall_context, fd, empty, (char *)(work + f[8]), f[9]);
            else
#endif
                rc = pc_syscall(267, fd, (long)empty, (long)(work + f[8]), (long)f[9], 0, 0);
            result = (uint64_t)rc;
            if (rc >= 0) {
                if ((uint64_t)rc > f[9]) return POOL_INVALID;
                extent = (uint64_t)rc;
            }
            ++ctx->counts.sha_calls;
            break;
        }
        case 6:
            if (f[3] || f[4] || f[5] || f[7] < 64 || f[7] > 64 + 33792 || f[9] != 256) return POOL_INVALID;
            ctx->child_work = 0;
            result = ctx->images->policy(work + f[6], f[7], work + f[8], f[9], &ctx->child_work, 8);
            if (result <= f[9]) extent = result;
            break;
        case 7:
            if (f[3] || f[4] || f[5] || f[7] != 16 || f[9] != 4096) return POOL_INVALID;
            ctx->child_work = 0;
            result = ctx->images->error_text(work + f[6], f[7], work + f[8], f[9], &ctx->child_work, 8);
            if (result <= f[9]) extent = result;
            break;
        default:
            return POOL_INVALID;
    }
    pc_put(wire + 80, result);
    pc_put(wire + 88, extent);
    pc_put(wire, UINT64_C(0x31303041534f5048));
    ctx->sequence = f[1];
    ++ctx->counts.effects;
#ifdef HIA_POOL_RESOLUTION_NATIVE_OBSERVED
    if (ctx->observer) ctx->observer(ctx->observer_context, 1, (const uint64_t *)(const void *)wire, work, ctx->work.capacity);
#endif
    return 0;
}
static uint64_t resolution_run(const struct pool_resolution_native_images *images,
    struct hia_runtime_statx_native_anchor *anchor, const void *wire, uint64_t size, struct pool_native_result *out
#ifdef HIA_POOL_RESOLUTION_NATIVE_OBSERVED
    , pool_resolution_native_observer observer, void *observer_context,
    const struct pool_resolution_native_syscalls *syscalls, void *syscall_context
#endif
) {
    if (!images || !images->resolution || !images->policy || !images->error_text || !images->metadata || !wire || !out ||
        size > (UINT64_C(4) << 20) || hia_runtime_statx_native_validate(anchor) != 0) return POOL_INVALID;
    if (out->self || out->magic || out->bytes || out->allocation.base) return POOL_INVALID;
    struct resolution_native ctx;
    pc_zero(&ctx, sizeof(ctx));
    for (unsigned i = 0; i < 4; ++i) ctx.handles[i].fd = -1;
    ctx.images = images;
    ctx.anchor = anchor;
#ifdef HIA_POOL_RESOLUTION_NATIVE_OBSERVED
    ctx.observer = observer;
    ctx.observer_context = observer_context;
    ctx.syscalls = syscalls;
    ctx.syscall_context = syscall_context;
#endif
    uint64_t rc;
    if ((rc = (uint64_t)pc_map_grow(&ctx.input, size ? size : 1, UINT64_C(4) << 20)) != 0 ||
        (rc = (uint64_t)pc_map_grow(&ctx.output, 32, UINT64_C(4) << 20)) != 0 ||
        (rc = (uint64_t)pc_map_grow(&ctx.work, 8, UINT64_C(16) << 20)) != 0) goto finish;
    pc_copy(ctx.input.data, wire, size);
    if ((rc = (uint64_t)pc_map_readonly(&ctx.input)) != 0) goto finish;
    for (;;) {
        uint64_t result = images->resolution(ctx.input.data, size, ctx.output.data, ctx.output.capacity, ctx.work.data, ctx.work.capacity);
        if (result == POOL_CALL) {
            if ((rc = resolution_effect(&ctx)) != 0) goto finish;
            continue;
        }
        if (result == POOL_GROW) {
            if (ctx.output.capacity < 32 || pc_word(ctx.output.data) != UINT64_C(0x3230305357524748) ||
                pc_word(ctx.output.data + 24)) { rc = POOL_INVALID; goto finish; }
            uint64_t kind = pc_word(ctx.output.data + 8), need = pc_word(ctx.output.data + 16);
            if (kind == 1) rc = (uint64_t)pc_map_grow(&ctx.work, need, UINT64_C(16) << 20);
            else if (kind == 2) rc = (uint64_t)pc_map_grow(&ctx.output, need, UINT64_C(4) << 20);
            else rc = POOL_INVALID;
            if (rc) goto finish;
            continue;
        }
        if (result < 64 || result > ctx.output.capacity || result >= UINT64_C(0xffff0000)) {
            rc = POOL_INVALID; goto finish;
        }
        ctx.counts.extent = result;
        for (unsigned i = 0; i < 4; ++i) if (ctx.handles[i].fd >= 0) ++ctx.counts.live_handles_at_terminal;
        *out = ctx.counts;
        pc_result_take(out, &ctx.output);
        rc = 0;
        break;
    }
finish:
    resolution_drop(&ctx);
    return rc;
}
uint64_t runtime_pool_system_resolution_run_native(const struct pool_resolution_native_images *images,
    struct hia_runtime_statx_native_anchor *anchor, const void *wire, uint64_t size, struct pool_native_result *out) {
    return resolution_run(images, anchor, wire, size, out
#ifdef HIA_POOL_RESOLUTION_NATIVE_OBSERVED
        , NULL, NULL, NULL, NULL
#endif
    );
}
uint64_t runtime_pool_system_resolution_result_free_native(struct pool_native_result *out) { return pc_result_free(out); }
#ifdef HIA_POOL_RESOLUTION_NATIVE_OBSERVED
uint64_t runtime_pool_system_resolution_run_observed_native(const struct pool_resolution_native_images *images,
    struct hia_runtime_statx_native_anchor *anchor, const void *wire, uint64_t size, struct pool_native_result *out,
    pool_resolution_native_observer observer, void *observer_context,
    const struct pool_resolution_native_syscalls *syscalls, void *syscall_context) {
    return resolution_run(images, anchor, wire, size, out, observer, observer_context, syscalls, syscall_context);
}
#endif
