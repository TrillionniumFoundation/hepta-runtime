// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
// Closed mechanical effects for the agent HIA. No libc/TLS/static writable
// state; one private socket, immutable input, and the existing process anchor.
#include "pool_agent_snapshot_native_bridge.h"
#define AGENT_WORK UINT64_C(196608)
#define AGENT_MAX_OUTPUT UINT64_C(4288)
#define AGENT_MAGIC UINT64_C(0x31304e4153504348)
#define AGENT_ACTION UINT64_C(0x31305853414f5048)
#define AGENT_ACK UINT64_C(0x31304153414f5048)
#define AGENT_RESULT UINT64_C(0x31305253414f5048)
#define AGENT_WAIT_PHASE UINT64_C(24)

struct pool_agent_native_request {
    uint64_t self, magic, busy, terminal, extent, sequence;
    struct pool_map allocation, input, output, work;
    struct pool_agent_native_images images;
    struct hia_runtime_statx_native_anchor *anchor;
    int fd;
    uint32_t padding;
    uint64_t effects, reads, written, received, sha_calls, timer_checks;
#ifdef HIA_POOL_AGENT_NATIVE_OBSERVED
    pool_agent_native_observer observer;
    void *observer_context;
#endif
};
struct agent_pollfd { int fd; short events, revents; };
struct agent_sockaddr { uint16_t family; unsigned char path[108]; };
static int agent_map_valid(const struct pool_map *m) {
    return m->base && (uintptr_t)m->base % 4096 == 0 && m->mapped >= 12288 &&
        m->mapped % 4096 == 0 && (uintptr_t)m->base <= UINTPTR_MAX - m->mapped &&
        m->capacity && m->capacity <= m->mapped - 8192 &&
        m->data == m->base + m->mapped - 4096 - m->capacity;
}
static int agent_valid(const struct pool_agent_native_request *c) {
    return c && c->self == (uint64_t)(uintptr_t)c && c->magic == AGENT_MAGIC &&
        agent_map_valid(&c->allocation) && c->allocation.data == (const void *)c &&
        c->allocation.capacity == sizeof(*c) && agent_map_valid(&c->input) &&
        c->input.capacity <= 4160 && agent_map_valid(&c->output) &&
        c->output.capacity <= AGENT_MAX_OUTPUT && agent_map_valid(&c->work) &&
        c->work.capacity <= AGENT_WORK && c->fd >= -1 && c->terminal <= 2 && c->padding == 0;
}
static void agent_close(struct pool_agent_native_request *c) {
    if (c->fd >= 0) {
        int fd = c->fd; c->fd = -1;
        (void)pc_syscall(3, fd, 0, 0, 0, 0, 0);
    }
}
static void agent_drop_maps(struct pool_agent_native_request *c) {
    agent_close(c);
    pc_map_drop(&c->input); pc_map_drop(&c->output); pc_map_drop(&c->work);
}
static uint64_t agent_effect(struct pool_agent_native_request *c) {
    if (c->work.capacity != AGENT_WORK) return POOL_INVALID;
    unsigned char *w = c->work.data, *action = w + 256;
    uint64_t f[16]; pc_copy(f, action, sizeof(f));
    if (f[0] != AGENT_ACTION || c->sequence == UINT64_MAX || f[1] != c->sequence + 1 ||
        f[5] || !pc_span(AGENT_WORK, f[6], f[7]) || !pc_span(AGENT_WORK, f[8], f[9])) return POOL_INVALID;
    for (unsigned i = 10; i < 16; ++i) if (f[i]) return POOL_INVALID;
    uint64_t result = 0, extent = 0;
    int scripted = 0;
#ifdef HIA_POOL_AGENT_NATIVE_OBSERVED
    if (c->observer) {
        uint64_t decision = c->observer(c->observer_context, 0, f, w, AGENT_WORK);
        if (decision > 1 || !pc_equal(f, action, 80) || !pc_equal(f + 12, action + 96, 32)) return POOL_INVALID;
        if (decision == 1) { result = pc_word(action + 80); extent = pc_word(action + 88); scripted = 1; }
        else if (!pc_equal(f, action, sizeof(f))) return POOL_INVALID;
    }
#endif
    /* The observed-only skip is an explicit syscall/child fault transport;
     * real owned FD accounting is never derived from a fabricated HIA token. */
    if (!scripted) switch (f[2]) {
        case 1:
            if (f[3] || f[4] || f[6] || f[7] || f[8] || f[9]) return POOL_INVALID;
            result = (uint64_t)pc_syscall(107, 0, 0, 0, 0, 0, 0);
            break;
        case 2: {
            if (f[3] || f[4] || f[6] != 8192 || f[7] < 64 || f[7] > 4160 || f[8] != 16384 || f[9] != 4240)
                return POOL_INVALID;
            struct pool_directory_native_images images = {c->images.directory, c->images.policy,
                c->images.error_text, c->images.metadata};
            struct pool_native_result child = {0};
            uint64_t rc = runtime_pool_profile_directory_run_native(&images, c->anchor,
                w + f[6], f[7], &child);
            if (rc) return rc;
            if (!child.bytes || child.extent > f[9] || child.live_handles_at_terminal) {
                (void)runtime_pool_profile_directory_result_free_native(&child); return POOL_INVALID;
            }
            extent = child.extent; pc_copy(w + f[8], child.bytes, extent);
            c->effects += child.effects;
            if (runtime_pool_profile_directory_result_free_native(&child)) return POOL_INVALID;
            break;
        }
        case 3: {
            if (f[3] || f[4] || f[6] || f[7] || f[8] || f[9] || c->fd >= 0) return POOL_INVALID;
            long fd = pc_syscall(41, 1, 0x80801, 0, 0, 0, 0);
            result = (uint64_t)fd;
            if (fd >= 0) {
                if ((uint64_t)fd > 2147483647) {
                    (void)pc_syscall(3, fd, 0, 0, 0, 0, 0); return POOL_INVALID;
                }
                c->fd = (int)fd; result = 1;
            }
            break;
        }
        case 4: {
            if (f[3] != 1 || c->fd < 0 || f[4] || f[6] != 576 || f[7] == 0 || f[7] >= 108 || f[8] || f[9])
                return POOL_INVALID;
            struct agent_sockaddr address; pc_zero(&address, sizeof(address)); address.family = 1;
            pc_copy(address.path, w + f[6], f[7]);
            result = (uint64_t)pc_syscall(42, c->fd, (long)&address, (long)(3 + f[7]), 0, 0, 0);
            break;
        }
        case 5: {
            if (f[3] != 1 || c->fd < 0 || (f[4] != 1 && f[4] != 4) || f[6] || f[7] || f[8] != 24752 || f[9] != 8)
                return POOL_INVALID;
            struct agent_pollfd p = {c->fd, (short)f[4], 0};
            long rc = pc_syscall(7, (long)&p, 1, 0, 0, 0, 0); result = (uint64_t)rc;
            if (rc >= 0) { pc_put(w + f[8], (uint16_t)p.revents); extent = 8; }
            break;
        }
        case 6: {
            if (f[3] != 1 || c->fd < 0 || f[4] || f[6] || f[7] || f[8] != 24752 || f[9] != 8) return POOL_INVALID;
            uint32_t value = 0, n = sizeof(value); pc_zero(w + f[8], 8);
            result = (uint64_t)pc_syscall(55, c->fd, 1, 4, (long)&value, (long)&n, 0);
            if (!result) { pc_put(w + f[8], value); extent = n; }
            break;
        }
        case 7: {
            if (f[3] != 1 || c->fd < 0 || f[4] || f[6] || f[7] || f[8] != 24736 || f[9] != 16) return POOL_INVALID;
            int32_t values[3] = {0, 0, 0}; uint32_t n = sizeof(values);
            pc_zero(w + f[8], 16);
            result = (uint64_t)pc_syscall(55, c->fd, 1, 17, (long)values, (long)&n, 0);
            if (!result) { pc_copy(w + f[8], values, sizeof(values)); extent = n; }
            break;
        }
        case 8: {
            if (f[3] != 1 || c->fd < 0 || f[4] != 16384 || f[6] < 24808 || f[6] >= 24813 ||
                f[7] != 24813 - f[6] || f[8] || f[9]) return POOL_INVALID;
            long n = pc_syscall(44, c->fd, (long)(w + f[6]), (long)f[7], 16384, 0, 0);
            result = (uint64_t)n; if (n > 0) c->written += (uint64_t)n;
            break;
        }
        case 9: {
            if (f[3] != 1 || c->fd < 0 || f[4] || f[6] || f[7] || f[9] == 0 ||
                !((f[8] >= 24800 && f[8] < 24804 && f[9] == 24804 - f[8]) ||
                (f[8] >= 32768 && f[8] < 98304 && f[9] <= 98304 - f[8]))) return POOL_INVALID;
            long n = pc_syscall(45, c->fd, (long)(w + f[8]), (long)f[9], 0, 0, 0);
            result = (uint64_t)n; ++c->reads;
            if (n >= 0) { extent = (uint64_t)n; c->received += extent; }
            break;
        }
        case 10:
            if (f[3] || f[4] || f[6] != 114696 || f[7] < 64 || f[7] > 65600 || f[8] != 180304 || f[9] != 256)
                return POOL_INVALID;
            result = c->images.policy(w + f[6], f[7], w + f[8], f[9], w + 184656, 8);
            if (result <= f[9]) extent = result;
            break;
        case 11:
            if (f[3] || f[4] > 2 || f[6] != 98304 || f[7] == 0 || f[7] > 16385 ||
                f[8] != 24768 || f[9] != 32 || w[98304] != f[4]) return POOL_INVALID;
            result = c->images.sha_stream(w + f[6], f[7], w + f[8], f[9], w + 184672, 1184);
            ++c->sha_calls; if (result <= f[9]) extent = result;
            break;
        case 12:
            if (f[3] || f[4] || f[6] || f[7] || f[8] != 24752 || f[9] != 16) return POOL_INVALID;
            result = (uint64_t)pc_clock((uint64_t *)(void *)(w + f[8]), (uint64_t *)(void *)(w + f[8] + 8));
            ++c->timer_checks; if (!result) extent = 16;
            break;
        case 13:
            if (f[3] || f[4] || f[6] != 114696 || f[7] != 16 || f[8] != 180560 || f[9] != 4096) return POOL_INVALID;
            result = c->images.error_text(w + f[6], f[7], w + f[8], f[9], w + 184656, 8);
            if (result <= f[9]) extent = result;
            break;
        case 14: {
            if (f[3] != 1 || c->fd < 0 || f[4] || f[6] || f[7] || f[8] || f[9]) return POOL_INVALID;
            int fd = c->fd; c->fd = -1;
            result = (uint64_t)pc_syscall(3, fd, 0, 0, 0, 0, 0);
            break;
        }
        default: return POOL_INVALID;
    }
    pc_put(action + 80, result); pc_put(action + 88, extent); pc_put(action, AGENT_ACK);
    c->sequence = f[1]; ++c->effects;
#ifdef HIA_POOL_AGENT_NATIVE_OBSERVED
    if (c->observer && c->observer(c->observer_context, 1, (const uint64_t *)(const void *)action, w, AGENT_WORK)) return POOL_INVALID;
#endif
    return 0;
}
static int agent_result_valid(const struct pool_agent_native_request *c, uint64_t n) {
    const unsigned char *p = c->output.data;
    if (n < 192 || n > c->output.capacity || pc_word(p) != AGENT_RESULT || pc_word(p + 8) > 2 ||
        pc_word(p + 16) > 4095 || pc_word(p + 24) != n - 192 || pc_word(p + 56) || pc_word(p + 176) || pc_word(p + 184)) return 0;
    if (!pc_word(p + 8)) {
        uint64_t pid = pc_word(p + 32);
        if (pid != (uint64_t)(int64_t)(int32_t)(uint32_t)pid) return 0;
        return n == 192 && !pc_word(p + 16) && pc_word(p + 40) <= 4294967295 && pc_word(p + 48) <= 4294967295 &&
            pc_word(p + 80) <= 4294967295 && pc_word(p + 88) <= 4294967295;
    }
    if (n == 192 || (pc_word(p + 8) == 2 && pc_word(p + 16))) return 0;
    for (unsigned i = 32; i < 192; i += 8) if (pc_word(p + i)) return 0;
    return 1;
}
static uint64_t agent_new(const struct pool_agent_native_images *images,
    struct hia_runtime_statx_native_anchor *anchor, const void *wire, uint64_t size,
    struct pool_agent_native_request **out
#ifdef HIA_POOL_AGENT_NATIVE_OBSERVED
    , pool_agent_native_observer observer, void *context
#endif
) {
    if (!out) return POOL_INVALID;
    *out = NULL;
    if (!images || !images->agent || !images->directory || !images->policy || !images->sha_stream ||
        !images->error_text || !images->metadata || !wire || size < 64 || size > 4160 ||
        hia_runtime_statx_native_validate(anchor) != 0) return POOL_INVALID;
    struct pool_map owner = {0};
    uint64_t rc = (uint64_t)pc_map_grow(&owner, sizeof(struct pool_agent_native_request), sizeof(struct pool_agent_native_request));
    if (rc) return rc;
    struct pool_agent_native_request *c = (void *)owner.data;
    pc_zero(c, sizeof(*c)); c->allocation = owner; c->fd = -1;
    c->images = *images; c->anchor = anchor;
#ifdef HIA_POOL_AGENT_NATIVE_OBSERVED
    c->observer = observer; c->observer_context = context;
#endif
    if ((rc = (uint64_t)pc_map_grow(&c->input, size, 4160)) ||
        (rc = (uint64_t)pc_map_grow(&c->output, 32, AGENT_MAX_OUTPUT)) ||
        (rc = (uint64_t)pc_map_grow(&c->work, 8, AGENT_WORK))) goto rejected;
    pc_copy(c->input.data, wire, size);
    if ((rc = (uint64_t)pc_map_readonly(&c->input))) goto rejected;
    c->self = (uint64_t)(uintptr_t)c; c->magic = AGENT_MAGIC;
    *out = c; return 0;
rejected:
    agent_drop_maps(c); pc_map_drop(&owner); return rc;
}
uint64_t runtime_pool_agent_snapshot_new_native(const struct pool_agent_native_images *images,
    struct hia_runtime_statx_native_anchor *anchor, const void *wire, uint64_t size,
    struct pool_agent_native_request **out) {
    return agent_new(images, anchor, wire, size, out
#ifdef HIA_POOL_AGENT_NATIVE_OBSERVED
        , NULL, NULL
#endif
    );
}
uint64_t runtime_pool_agent_snapshot_poll_native(struct pool_agent_native_request *c) {
    if (!agent_valid(c)) return POOL_INVALID;
    uint64_t expected = 0;
    if (!__atomic_compare_exchange_n(&c->busy, &expected, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return POOL_INVALID;
    uint64_t rc = POOL_INVALID;
    if (c->terminal) { rc = c->terminal == 1 ? c->extent : POOL_INVALID; goto done; }
    for (;;) {
        uint64_t code = c->images.agent(c->input.data, c->input.capacity,
            c->output.data, c->output.capacity, c->work.data, c->work.capacity);
        if (code == POOL_CALL) {
            rc = agent_effect(c); if (rc) goto failed;
            continue;
        }
        if (code == POOL_GROW) {
            if (c->output.capacity < 32 || pc_word(c->output.data) != UINT64_C(0x3230305357524748) || pc_word(c->output.data + 24)) goto failed;
            uint64_t kind = pc_word(c->output.data + 8), need = pc_word(c->output.data + 16);
            if (kind == 1) rc = (uint64_t)pc_map_grow(&c->work, need, AGENT_WORK);
            else if (kind == 2) rc = (uint64_t)pc_map_grow(&c->output, need, AGENT_MAX_OUTPUT);
            else goto failed;
            if (rc) goto failed;
            continue;
        }
        if (code == POOL_AGENT_WAIT) {
            if (c->work.capacity != AGENT_WORK || pc_word(c->work.data + 8) != AGENT_WAIT_PHASE || c->fd < 0) goto failed;
            rc = code; goto done;
        }
        if (!agent_result_valid(c, code) || c->fd != -1) goto failed;
        c->extent = code;
        rc = (uint64_t)pc_map_readonly(&c->output);
        if (rc) goto failed;
        c->terminal = 1; rc = code; goto done;
    }
failed:
    agent_close(c); c->terminal = 2; rc = POOL_INVALID;
done:
    __atomic_store_n(&c->busy, 0, __ATOMIC_RELEASE); return rc;
}
uint64_t runtime_pool_agent_snapshot_result_native(struct pool_agent_native_request *c, const void **wire, uint64_t *extent) {
    if (!wire || !extent) return POOL_INVALID;
    *wire = NULL; *extent = 0;
    if (!agent_valid(c) || __atomic_load_n(&c->busy, __ATOMIC_ACQUIRE) || c->terminal != 1 || !agent_result_valid(c, c->extent)) return POOL_INVALID;
    *wire = c->output.data; *extent = c->extent; return c->extent;
}
uint64_t runtime_pool_agent_snapshot_free_native(struct pool_agent_native_request *c) {
    if (!agent_valid(c) || __atomic_load_n(&c->busy, __ATOMIC_ACQUIRE)) return POOL_INVALID;
    struct pool_map owner = c->allocation;
    agent_drop_maps(c); pc_zero(c, sizeof(*c)); pc_map_drop(&owner); return 0;
}
#ifdef HIA_POOL_AGENT_NATIVE_OBSERVED
uint64_t runtime_pool_agent_snapshot_new_observed_native(const struct pool_agent_native_images *images,
    struct hia_runtime_statx_native_anchor *anchor, const void *wire, uint64_t size,
    struct pool_agent_native_request **out, pool_agent_native_observer observer, void *context) {
    return agent_new(images, anchor, wire, size, out, observer, context);
}
#endif
