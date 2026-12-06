// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include "pool_profile_directory_native_bridge.h"
struct directory_handle { uint64_t token; int fd; };
struct directory_native {
    struct pool_map input, output, work;
    const struct pool_directory_native_images *images;
    struct hia_runtime_statx_native_anchor *anchor;
    struct directory_handle handles[4];
    uint64_t next_handle, sequence;
    struct pool_native_result counts;
#ifdef HIA_POOL_DIRECTORY_NATIVE_OBSERVED
    pool_directory_native_observer observer;
    void *observer_context;
#endif
};
static int directory_fd(struct directory_native *ctx, uint64_t token) {
    for (unsigned i = 0; i < 4; ++i)
        if (ctx->handles[i].fd >= 0 && ctx->handles[i].token == token) return ctx->handles[i].fd;
    return -1;
}
static uint64_t directory_take(struct directory_native *ctx, long fd) {
    if (fd < 0) return (uint64_t)fd;
    if ((uint64_t)fd <= UINT64_C(2147483647)) {
        for (unsigned i = 0; i < 4; ++i) {
            if (ctx->handles[i].fd < 0 && ctx->next_handle < UINT64_MAX - 4095) {
                uint64_t token = ++ctx->next_handle;
                ctx->handles[i] = (struct directory_handle){token, (int)fd};
                return token;
            }
        }
    }
    (void)pc_syscall(3, fd, 0, 0, 0, 0, 0);
    return (uint64_t)-75;
}
static uint64_t directory_close(struct directory_native *ctx, uint64_t token) {
    for (unsigned i = 0; i < 4; ++i) {
        if (ctx->handles[i].fd >= 0 && ctx->handles[i].token == token) {
            int fd = ctx->handles[i].fd;
            ctx->handles[i] = (struct directory_handle){0, -1};
            return (uint64_t)pc_syscall(3, fd, 0, 0, 0, 0, 0);
        }
    }
    return (uint64_t)-9;
}
static void directory_drop(struct directory_native *ctx) {
    for (unsigned i = 0; i < 4; ++i) {
        if (ctx->handles[i].fd >= 0) {
            int fd = ctx->handles[i].fd;
            ctx->handles[i] = (struct directory_handle){0, -1};
            (void)pc_syscall(3, fd, 0, 0, 0, 0, 0);
        }
    }
    pc_map_drop(&ctx->input); pc_map_drop(&ctx->output); pc_map_drop(&ctx->work);
}
static uint64_t directory_effect(struct directory_native *ctx) {
    if (ctx->work.capacity != 65536) return POOL_INVALID;
    unsigned char *w = ctx->work.data, *action = w + 256;
    uint64_t f[16]; pc_copy(f, action, sizeof(f));
    if (f[0] != UINT64_C(0x31303058444f5048) || ctx->sequence == UINT64_MAX || f[1] != ctx->sequence + 1)
        return POOL_INVALID;
    for (unsigned i = 10; i < 16; ++i) if (f[i]) return POOL_INVALID;
    if (!pc_span(ctx->work.capacity, f[6], f[7]) || !pc_span(ctx->work.capacity, f[8], f[9])) return POOL_INVALID;
#ifdef HIA_POOL_DIRECTORY_NATIVE_OBSERVED
    if (ctx->observer) ctx->observer(ctx->observer_context, 0, f, w, ctx->work.capacity);
    if (!pc_equal(f, action, sizeof(f))) return POOL_INVALID;
#endif
    uint64_t result = 0, extent = 0; int fd;
    switch (f[2]) {
        case 1: {
            if (f[3] || f[4] || f[5] || f[6] || f[7] || f[8] || f[9]) return POOL_INVALID;
            const char root[2] = {'/', 0};
            result = directory_take(ctx, pc_syscall(257, -100, (long)root, 524288, 0, 0, 0));
            ++ctx->counts.reads;
            break;
        }
        case 2:
            fd = directory_fd(ctx, f[3]);
            if (fd < 0 || f[4] != 722944 || f[5] || f[6] != 16384 || f[7] == 0 || f[7] > 4097 ||
                f[8] || f[9] || !pc_cstring(w + f[6], f[7])) return POOL_INVALID;
            result = directory_take(ctx, pc_syscall(257, fd, (long)(w + f[6]), (long)f[4], 0, 0, 0));
            ++ctx->counts.reads;
            break;
        case 3:
            if (f[4] || f[5] || f[6] || f[7] || f[8] || f[9]) return POOL_INVALID;
            result = directory_close(ctx, f[3]); ++ctx->counts.current_calls;
            break;
        case 4:
            fd = directory_fd(ctx, f[3]);
            if (fd < 0 || f[4] || f[5] || f[6] || f[7] || f[8] != 20640 || f[9] != 80) return POOL_INVALID;
            result = pc_metadata_stamp(ctx->images->metadata, ctx->anchor, fd, w + f[8]);
            if (result == POOL_INVALID) return result;
            if (result == 0) extent = 80;
            ++ctx->counts.bytes_read;
            break;
        case 5: {
            fd = directory_fd(ctx, f[3]);
            if (fd < 0 || f[4] != 256 || f[5] || f[6] != 12288 || f[7] == 0 || f[7] > 4097 ||
                f[8] != 20480 || f[9] != 80 || !pc_cstring(w + f[6], f[7])) return POOL_INVALID;
            /* Original socket_stamp_inner uses raw libc::fstatat, not std
             * File::metadata. Preserve that one raw syscall and its bytes. */
            uint64_t raw[18]; pc_zero(raw, sizeof(raw));
            long rc = pc_syscall(262, fd, (long)(w + f[6]), (long)raw, 256, 0, 0);
            result = (uint64_t)rc;
            if (rc == 0) {
                uint64_t stamp[10] = {raw[0], raw[1], raw[3] >> 32, raw[3] & UINT64_C(0xffffffff),
                    raw[2], raw[6], raw[11], raw[12], raw[13], raw[14]};
                pc_copy(w + f[8], stamp, sizeof(stamp)); extent = sizeof(stamp);
            }
            ++ctx->counts.bytes_read;
            break;
        }
        case 6:
            if (f[3] || f[4] || f[5] || f[6] != 24576 || f[7] < 64 || f[7] > 4160 ||
                f[8] != 32768 || f[9] != 256) return POOL_INVALID;
            result = ctx->images->policy(w + f[6], f[7], w + f[8], f[9], w + 45056, 8);
            if (result <= f[9]) extent = result;
            break;
        case 7:
            if (f[3] || f[4] || f[5] || f[6] != 24576 || f[7] != 16 || f[8] != 36864 || f[9] != 4096)
                return POOL_INVALID;
            result = ctx->images->error_text(w + f[6], f[7], w + f[8], f[9], w + 45056, 8);
            if (result <= f[9]) extent = result;
            break;
        default: return POOL_INVALID;
    }
    pc_put(action + 80, result); pc_put(action + 88, extent);
    pc_put(action, UINT64_C(0x31303041444f5048));
    ctx->sequence = f[1]; ++ctx->counts.effects;
#ifdef HIA_POOL_DIRECTORY_NATIVE_OBSERVED
    if (ctx->observer) ctx->observer(ctx->observer_context, 1, (const uint64_t *)(const void *)action, w, ctx->work.capacity);
#endif
    return 0;
}
static uint64_t directory_run(const struct pool_directory_native_images *images,
    struct hia_runtime_statx_native_anchor *anchor, const void *wire, uint64_t size,
    struct pool_native_result *out
#ifdef HIA_POOL_DIRECTORY_NATIVE_OBSERVED
    , pool_directory_native_observer observer, void *context
#endif
) {
    if (!images || !images->directory || !images->policy || !images->error_text || !images->metadata ||
        !wire || !out || size > 4160 || hia_runtime_statx_native_validate(anchor) != 0) return POOL_INVALID;
    if (out->self || out->magic || out->bytes || out->allocation.base) return POOL_INVALID;
    struct directory_native ctx; pc_zero(&ctx, sizeof(ctx));
    for (unsigned i = 0; i < 4; ++i) ctx.handles[i].fd = -1;
    ctx.images = images; ctx.anchor = anchor;
#ifdef HIA_POOL_DIRECTORY_NATIVE_OBSERVED
    ctx.observer = observer; ctx.observer_context = context;
#endif
    uint64_t rc;
    if ((rc = (uint64_t)pc_map_grow(&ctx.input, size ? size : 1, 4160)) ||
        (rc = (uint64_t)pc_map_grow(&ctx.output, 32, 4240)) ||
        (rc = (uint64_t)pc_map_grow(&ctx.work, 8, 65536))) goto finish;
    pc_copy(ctx.input.data, wire, size);
    if ((rc = (uint64_t)pc_map_readonly(&ctx.input))) goto finish;
    for (;;) {
        uint64_t code = images->directory(ctx.input.data, size, ctx.output.data, ctx.output.capacity, ctx.work.data, ctx.work.capacity);
        if (code == POOL_CALL) {
            if ((rc = directory_effect(&ctx))) goto finish;
            continue;
        }
        if (code == POOL_GROW) {
            if (ctx.output.capacity < 32 || pc_word(ctx.output.data) != UINT64_C(0x3230305357524748) ||
                pc_word(ctx.output.data + 24)) { rc = POOL_INVALID; goto finish; }
            uint64_t kind = pc_word(ctx.output.data + 8), need = pc_word(ctx.output.data + 16);
            if (kind == 1) rc = (uint64_t)pc_map_grow(&ctx.work, need, 65536);
            else if (kind == 2) rc = (uint64_t)pc_map_grow(&ctx.output, need, 4240);
            else rc = POOL_INVALID;
            if (rc) goto finish;
            continue;
        }
        if (code < 144 || code > ctx.output.capacity || code >= UINT64_C(0xffff0000)) { rc = POOL_INVALID; goto finish; }
        ctx.counts.extent = code;
        for (unsigned i = 0; i < 4; ++i) if (ctx.handles[i].fd >= 0) ++ctx.counts.live_handles_at_terminal;
        *out = ctx.counts; pc_result_take(out, &ctx.output); rc = 0; break;
    }
finish:
    directory_drop(&ctx);
    return rc;
}
uint64_t runtime_pool_profile_directory_run_native(const struct pool_directory_native_images *images,
    struct hia_runtime_statx_native_anchor *anchor, const void *wire, uint64_t size, struct pool_native_result *out) {
    return directory_run(images, anchor, wire, size, out
#ifdef HIA_POOL_DIRECTORY_NATIVE_OBSERVED
        , NULL, NULL
#endif
    );
}
uint64_t runtime_pool_profile_directory_result_free_native(struct pool_native_result *out) { return pc_result_free(out); }
#ifdef HIA_POOL_DIRECTORY_NATIVE_OBSERVED
uint64_t runtime_pool_profile_directory_run_observed_native(const struct pool_directory_native_images *images,
    struct hia_runtime_statx_native_anchor *anchor, const void *wire, uint64_t size, struct pool_native_result *out,
    pool_directory_native_observer observer, void *context) {
    return directory_run(images, anchor, wire, size, out, observer, context);
}
#endif
