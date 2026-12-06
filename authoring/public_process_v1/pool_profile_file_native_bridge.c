// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// The complete original ten file-effect actions, executed without libc/TLS.
// Metadata uses the already qualified original Rust metadata HIA and the one
// borrowed process anchor. File decisions remain in the unchanged file HIA.
#include "pool_profile_file_native_bridge.h"

struct file_handle { uint64_t token; int fd; };
struct file_native {
    struct pool_map input, output, work;
    const struct pool_file_native_images *images;
    struct hia_runtime_statx_native_anchor *anchor;
    const uint64_t *stop;
    struct file_handle handles[4];
    uint64_t next_handle, sequence;
    struct pool_native_result counts;
#ifdef HIA_POOL_FILE_NATIVE_OBSERVED
    pool_file_native_observer observer;
    void *observer_context;
#endif
};

static int file_fd(struct file_native *ctx, uint64_t token) {
    for (unsigned i = 0; i < 4; ++i)
        if (ctx->handles[i].fd >= 0 && ctx->handles[i].token == token) return ctx->handles[i].fd;
    return -1;
}
static uint64_t file_take(struct file_native *ctx, long fd) {
    if (fd < 0) return (uint64_t)fd;
    if ((uint64_t)fd <= UINT64_C(2147483647)) {
        for (unsigned i = 0; i < 4; ++i) {
            if (ctx->handles[i].fd < 0 && ctx->next_handle < UINT64_MAX - 4095) {
                uint64_t token = ++ctx->next_handle;
                ctx->handles[i] = (struct file_handle){token, (int)fd};
                return token;
            }
        }
    }
    (void)pc_syscall(3, fd, 0, 0, 0, 0, 0);
    return (uint64_t)-75;
}
static uint64_t file_close(struct file_native *ctx, uint64_t token) {
    for (unsigned i = 0; i < 4; ++i) {
        if (ctx->handles[i].fd >= 0 && ctx->handles[i].token == token) {
            int fd = ctx->handles[i].fd;
            ctx->handles[i] = (struct file_handle){0, -1};
            return (uint64_t)pc_syscall(3, fd, 0, 0, 0, 0, 0);
        }
    }
    return (uint64_t)-9;
}
static void file_drop(struct file_native *ctx) {
    for (unsigned i = 0; i < 4; ++i) {
        if (ctx->handles[i].fd >= 0) {
            int fd = ctx->handles[i].fd;
            ctx->handles[i] = (struct file_handle){0, -1};
            (void)pc_syscall(3, fd, 0, 0, 0, 0, 0);
        }
    }
    pc_map_drop(&ctx->input);
    pc_map_drop(&ctx->output);
    pc_map_drop(&ctx->work);
}
static uint64_t file_effect(struct file_native *ctx) {
    if (ctx->work.capacity < 65536) return POOL_INVALID;
    unsigned char *work = ctx->work.data, *wire = work + 256;
    uint64_t f[16];
    pc_copy(f, wire, sizeof(f));
    if (f[0] != UINT64_C(0x31303058464f5048) || ctx->sequence == UINT64_MAX || f[1] != ctx->sequence + 1)
        return POOL_INVALID;
    for (unsigned i = 10; i < 16; ++i) if (f[i]) return POOL_INVALID;
    if (!pc_span(ctx->work.capacity, f[6], f[7]) || !pc_span(ctx->work.capacity, f[8], f[9])) return POOL_INVALID;
#ifdef HIA_POOL_FILE_NATIVE_OBSERVED
    if (ctx->observer) ctx->observer(ctx->observer_context, 0, f, work, ctx->work.capacity);
    if (!pc_equal(f, wire, sizeof(f))) return POOL_INVALID;
#endif
    uint64_t result = 0, extent = 0;
    int fd;
    switch (f[2]) {
        case 1: {
            if (f[3] || f[4] || f[5] || f[6] || f[7] || f[8] != 8480 || f[9] != 24) return POOL_INVALID;
            uint64_t values[3] = {0, 0, 0};
            result = (uint64_t)pc_clock(&values[0], &values[1]);
            ++ctx->counts.current_calls;
            if (result == 0) {
                values[2] = ctx->stop == NULL ? 0 : __atomic_load_n(ctx->stop, __ATOMIC_ACQUIRE);
                pc_copy(work + f[8], values, sizeof(values));
                extent = sizeof(values);
            }
            break;
        }
        case 2: {
            if (f[3] || f[4] || f[5] || f[6] || f[7] || f[8] || f[9]) return POOL_INVALID;
            /* The unchanged HIA P_ROOT transition retries EINTR exactly. */
            const char root[2] = {'/', 0};
            result = file_take(ctx, pc_syscall(257, -100, (long)root, 524288, 0, 0, 0));
            break;
        }
        case 3:
            fd = file_fd(ctx, f[3]);
            if (fd < 0 || (f[4] != 657408 && f[4] != 722944) || f[5] || f[6] != 49152 ||
                f[7] == 0 || f[7] > 4097 || f[8] || f[9] || !pc_cstring(work + f[6], f[7])) return POOL_INVALID;
            result = file_take(ctx, pc_syscall(257, fd, (long)(work + f[6]), (long)f[4], 0, 0, 0));
            break;
        case 4:
            if (f[4] || f[5] || f[6] || f[7] || f[8] || f[9]) return POOL_INVALID;
            result = file_close(ctx, f[3]);
            break;
        case 5:
            fd = file_fd(ctx, f[3]);
            if (fd < 0 || f[4] || f[5] || f[6] || f[7] || f[8] != 8320 || f[9] != 80) return POOL_INVALID;
            result = pc_metadata_stamp(ctx->images->metadata, ctx->anchor, fd, work + f[8]);
            if (result == POOL_INVALID) return result;
            if (result == 0) extent = 80;
            break;
        case 6: {
            fd = file_fd(ctx, f[3]);
            if (fd < 0 || f[4] || f[5] || f[6] || f[7] || f[8] || f[9]) return POOL_INVALID;
            const char name[] = "security.capability";
            result = (uint64_t)pc_syscall(193, fd, (long)name, 0, 0, 0, 0);
            break;
        }
        case 7:
            if (f[3] || f[4] || f[5] || f[6] != 40000 || f[7] < 64 || f[7] > 4160 ||
                f[8] != 45056 || f[9] != 256) return POOL_INVALID;
            result = ctx->images->policy(work + f[6], f[7], work + f[8], f[9], work + 48000, 8);
            if (result <= f[9]) extent = result;
            break;
        case 8:
            if (f[3] || f[4] > 2 || f[5] || f[6] != 16384 || f[7] == 0 || f[7] > 16385 ||
                f[8] != 8448 || f[9] != 32 || work[16384] != f[4]) return POOL_INVALID;
            result = ctx->images->sha_stream(work + f[6], f[7], work + f[8], f[9], work + 32832, 1184);
            ++ctx->counts.sha_calls;
            if (result <= f[9]) extent = result;
            break;
        case 9: {
            fd = file_fd(ctx, f[3]);
            if (fd < 0 || f[4] || f[5] || f[6] || f[7] || f[8] != 16385 || f[9] == 0 || f[9] > 16384)
                return POOL_INVALID;
            long rc = pc_syscall(0, fd, (long)(work + f[8]), (long)f[9], 0, 0, 0);
            result = (uint64_t)rc;
            ++ctx->counts.reads;
            if (rc >= 0) { extent = (uint64_t)rc; ctx->counts.bytes_read += extent; }
            break;
        }
        case 10:
            if (f[3] || f[4] || f[5] || f[6] != 40000 || f[7] != 16 || f[8] != 55296 || f[9] != 4096)
                return POOL_INVALID;
            result = ctx->images->error_text(work + f[6], f[7], work + f[8], f[9], work + 48000, 8);
            if (result <= f[9]) extent = result;
            break;
        default:
            return POOL_INVALID;
    }
    pc_put(wire + 80, result);
    pc_put(wire + 88, extent);
    pc_put(wire, UINT64_C(0x31303041464f5048));
    ctx->sequence = f[1];
    ++ctx->counts.effects;
#ifdef HIA_POOL_FILE_NATIVE_OBSERVED
    if (ctx->observer) ctx->observer(ctx->observer_context, 1, (const uint64_t *)(const void *)wire, work, ctx->work.capacity);
#endif
    return 0;
}
static uint64_t file_run(const struct pool_file_native_images *images,
    struct hia_runtime_statx_native_anchor *anchor, const void *wire, uint64_t size,
    const uint64_t *stop, struct pool_native_result *out
#ifdef HIA_POOL_FILE_NATIVE_OBSERVED
    , pool_file_native_observer observer, void *observer_context
#endif
) {
    if (!images || !images->file || !images->policy || !images->sha_stream || !images->error_text || !images->metadata ||
        !wire || !out || size > (UINT64_C(128) << 20) || hia_runtime_statx_native_validate(anchor) != 0)
        return POOL_INVALID;
    if (out->self || out->magic || out->bytes || out->allocation.base) return POOL_INVALID;
    struct file_native ctx;
    pc_zero(&ctx, sizeof(ctx));
    for (unsigned i = 0; i < 4; ++i) ctx.handles[i].fd = -1;
    ctx.images = images;
    ctx.anchor = anchor;
    ctx.stop = stop;
#ifdef HIA_POOL_FILE_NATIVE_OBSERVED
    ctx.observer = observer;
    ctx.observer_context = observer_context;
#endif
    uint64_t rc;
    if ((rc = (uint64_t)pc_map_grow(&ctx.input, size ? size : 1, UINT64_C(128) << 20)) != 0 ||
        (rc = (uint64_t)pc_map_grow(&ctx.output, 32, UINT64_C(128) << 20)) != 0 ||
        (rc = (uint64_t)pc_map_grow(&ctx.work, 8, UINT64_C(256) << 20)) != 0) goto finish;
    pc_copy(ctx.input.data, wire, size);
    if ((rc = (uint64_t)pc_map_readonly(&ctx.input)) != 0) goto finish;
    for (;;) {
        uint64_t result = images->file(ctx.input.data, size, ctx.output.data, ctx.output.capacity, ctx.work.data, ctx.work.capacity);
        if (result == POOL_CALL) {
            if ((rc = file_effect(&ctx)) != 0) goto finish;
            continue;
        }
        if (result == POOL_GROW) {
            if (ctx.output.capacity < 32 || pc_word(ctx.output.data) != UINT64_C(0x3230305357524748) ||
                pc_word(ctx.output.data + 24)) { rc = POOL_INVALID; goto finish; }
            uint64_t kind = pc_word(ctx.output.data + 8), need = pc_word(ctx.output.data + 16);
            if (kind == 1) rc = (uint64_t)pc_map_grow(&ctx.work, need, UINT64_C(256) << 20);
            else if (kind == 2) rc = (uint64_t)pc_map_grow(&ctx.output, need, UINT64_C(128) << 20);
            else rc = POOL_INVALID;
            if (rc) goto finish;
            continue;
        }
        if (result < 176 || result > ctx.output.capacity || result >= UINT64_C(0xffff0000)) {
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
    file_drop(&ctx);
    return rc;
}
uint64_t runtime_pool_profile_file_run_native(const struct pool_file_native_images *images,
    struct hia_runtime_statx_native_anchor *anchor, const void *wire, uint64_t size,
    const uint64_t *stop, struct pool_native_result *out) {
    return file_run(images, anchor, wire, size, stop, out
#ifdef HIA_POOL_FILE_NATIVE_OBSERVED
        , NULL, NULL
#endif
    );
}
uint64_t runtime_pool_profile_file_result_free_native(struct pool_native_result *out) { return pc_result_free(out); }
#ifdef HIA_POOL_FILE_NATIVE_OBSERVED
uint64_t runtime_pool_profile_file_run_observed_native(const struct pool_file_native_images *images,
    struct hia_runtime_statx_native_anchor *anchor, const void *wire, uint64_t size,
    const uint64_t *stop, struct pool_native_result *out, pool_file_native_observer observer, void *observer_context) {
    return file_run(images, anchor, wire, size, stop, out, observer, observer_context);
}
#endif
