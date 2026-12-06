// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Profile HIA action transport only: raw allocation/clock/env observation,
// actual installed query and existing qualified child carriers. No libc/TLS.
#include "pool_profile_capability_native_bridge.h"
#include "pool_profile_file_native_bridge.h"
#include "pool_system_resolution_native_bridge.h"
#include "pool_profile_directory_native_bridge.h"
#include "pool_profile_installed_query_bridge.h"

#define CAP_REQUEST UINT64_C(0x31305143504f5048)
#define CAP_RESPONSE UINT64_C(0x31305043504f5048)
#define CAP_STATE UINT64_C(0x31305343504f5048)
#define CAP_ACTION UINT64_C(0x31305843504f5048)
#define CAP_ACK UINT64_C(0x31304143504f5048)
#define CAP_MAGIC UINT64_C(0x31304e43504f5048)
#define CAP_WORK UINT64_C(37748736)
#define CAP_MAX_OUTPUT UINT64_C(4294901760)
#define CAP_MAX_WORK (CAP_WORK + CAP_MAX_OUTPUT)
#define CAP_INPUT UINT64_C(33554432)
#define CAP_TEMP UINT64_C(12582912)

struct pool_profile_native {
    uint64_t magic, self;
    struct pool_map allocation, loaded, view;
    uint64_t view_bytes;
    struct pool_profile_capability_native_images images;
    struct pool_profile_installed_query_capability query;
    const char *const *envp;
    struct hia_runtime_statx_native_anchor *anchor;
};
struct profile_call {
    struct pool_map input, output, work;
    const struct pool_profile_capability_native_images *images;
    const struct pool_profile_installed_query_capability *query;
    const char *const *envp;
    struct hia_runtime_statx_native_anchor *anchor;
    const uint64_t *stop;
    uint64_t input_bytes, sequence;
    struct pool_native_result counts;
#ifdef HIA_POOL_CAPABILITY_NATIVE_OBSERVED
    pool_profile_capability_observer observer;
    void *observer_context;
#endif
};

static int profile_images(const struct pool_profile_capability_native_images *p) {
    return p && p->capability && p->specification && p->file && p->resolution && p->directory &&
        p->hosts && p->policy && p->sha_stream && p->error_text && p->metadata;
}
static int profile_query(const struct pool_profile_installed_query_capability *p) {
    return p && p->actual_engine && p->enter && p->leave;
}
static int profile_map(const struct pool_map *m) {
    return m->base && (uintptr_t)m->base % 4096 == 0 && m->mapped >= 12288 &&
        m->mapped % 4096 == 0 && (uintptr_t)m->base <= UINTPTR_MAX - m->mapped &&
        m->capacity <= m->mapped - 8192 &&
        m->data == m->base + m->mapped - 4096 - m->capacity;
}
static int profile_valid(const struct pool_profile_native *p) {
    return p && p->magic == CAP_MAGIC && p->self == (uint64_t)(uintptr_t)p &&
        profile_map(&p->allocation) && p->allocation.data == (const unsigned char *)p &&
        p->allocation.capacity == sizeof(*p) && profile_map(&p->loaded) &&
        p->loaded.capacity >= CAP_WORK && p->loaded.capacity <= CAP_MAX_WORK &&
        pc_word(p->loaded.data) == CAP_STATE && pc_word(p->loaded.data + 40) == 1 &&
        pc_word(p->loaded.data + 48) == 1 && pc_word(p->loaded.data + 64) == 0 &&
        profile_map(&p->view) && p->view_bytes >= 256 && p->view_bytes <= p->view.capacity &&
        pc_word(p->view.data) == CAP_RESPONSE && pc_word(p->view.data + 8) == 0 &&
        profile_images(&p->images) && profile_query(&p->query) && p->envp &&
        hia_runtime_statx_native_validate(p->anchor) == 0;
}
static int profile_empty(const struct pool_native_result *out) {
    if (!out) return 0;
    const unsigned char *p = (const void *)out;
    for (uint64_t i = 0; i < sizeof(*out); ++i) if (p[i]) return 0;
    return 1;
}
static void profile_call_drop(struct profile_call *c) {
    pc_map_drop(&c->input);
    pc_map_drop(&c->output);
    pc_map_drop(&c->work);
}
static uint64_t profile_pure(pool_image image, const void *input, uint64_t bytes,
    uint64_t initial_output, uint64_t maximum_output, uint64_t initial_work,
    uint64_t maximum_work, struct pool_map *output, uint64_t *used) {
    struct pool_map work = {0};
    uint64_t rc;
    if ((rc = (uint64_t)pc_map_grow(output, initial_output, maximum_output)) ||
        (rc = (uint64_t)pc_map_grow(&work, initial_work, maximum_work))) goto done;
    for (;;) {
        uint64_t code = image(input, bytes, output->data, output->capacity, work.data, work.capacity);
        if (code == POOL_GROW) {
            if (output->capacity < 32 || pc_word(output->data) != UINT64_C(0x3230305357524748) ||
                pc_word(output->data + 24)) { rc = POOL_INVALID; break; }
            uint64_t kind = pc_word(output->data + 8), need = pc_word(output->data + 16);
            if (kind == 1) rc = (uint64_t)pc_map_grow(&work, need, maximum_work);
            else if (kind == 2) rc = (uint64_t)pc_map_grow(output, need, maximum_output);
            else if (kind == 3 && need == 0) rc = (uint64_t)-12;
            else rc = POOL_INVALID;
            if (rc) break;
            continue;
        }
        if (code > maximum_output || code > output->capacity || code >= UINT64_C(0xffff0000)) {
            rc = POOL_INVALID; break;
        }
        *used = code;
        rc = 0;
        break;
    }
done:
    pc_map_drop(&work);
    if (rc) pc_map_drop(output);
    return rc;
}
/* The engine's owner grants a serial lease; all copied bytes, including a
 * complete failure response, are detached before releasing it. No pointer to
 * an engine workspace survives this function. */
static uint64_t profile_query_copy(const struct pool_profile_installed_query_capability *q,
    uint64_t operation, struct pool_map *copy, uint64_t *used) {
    uint64_t rc = q->enter(q->serial_context);
    if (rc) return rc;
    uint64_t wire[3] = {UINT64_C(0x3130514746435248), operation, 0};
    const void *borrowed = NULL;
    uint64_t bytes = 0;
    uint32_t code = runtime_pool_profile_installed_config_query(q->actual_engine,
        wire, sizeof(wire), &borrowed, &bytes);
    if (code < 32 || (uint64_t)code != bytes || bytes > CAP_MAX_OUTPUT || !borrowed ||
        (uintptr_t)borrowed > UINTPTR_MAX - bytes) rc = POOL_INVALID;
    else {
        rc = (uint64_t)pc_map_grow(copy, bytes, CAP_MAX_OUTPUT);
        if (!rc) { pc_copy(copy->data, borrowed, bytes); *used = bytes; }
    }
    uint64_t released = q->leave(q->serial_context);
    if (released) rc = POOL_INVALID;
    if (rc) { *used = 0; pc_map_drop(copy); }
    return rc;
}
static uint64_t profile_hosts(struct profile_call *c, struct pool_map *out, uint64_t *used) {
    struct pool_map snapshot = {0}, input = {0};
    uint64_t n = 0, rc = profile_query_copy(c->query, 16, &snapshot, &n);
    if (rc) return rc;
    if (n > CAP_MAX_OUTPUT - 32) { rc = (uint64_t)-12; goto done; }
    if ((rc = (uint64_t)pc_map_grow(&input, n + 32, CAP_MAX_OUTPUT))) goto done;
    pc_put(input.data, UINT64_C(0x31305150434f5048)); /* HPOCPQ01 */
    pc_put(input.data + 8, 0);
    pc_put(input.data + 16, n);
    pc_put(input.data + 24, 0);
    pc_copy(input.data + 32, snapshot.data, n);
    pc_map_drop(&snapshot);
    if ((rc = (uint64_t)pc_map_readonly(&input))) goto done;
    rc = profile_pure(c->images->hosts, input.data, n + 32, 64, CAP_MAX_OUTPUT,
        32768, 32768, out, used);
done:
    pc_map_drop(&snapshot);
    pc_map_drop(&input);
    return rc;
}
static uint64_t profile_environment(const char *const *envp, struct pool_map *out, uint64_t *used) {
    const char key[] = "SSH_AUTH_SOCK=";
    const unsigned char *value = NULL;
    uint64_t n = 0;
    for (uint64_t i = 0; envp[i]; ++i) {
        const unsigned char *p = (const unsigned char *)envp[i];
        uint64_t j = 0;
        while (j < sizeof(key) - 1 && p[j] == (unsigned char)key[j]) ++j;
        if (j == sizeof(key) - 1) { value = p + j; break; }
    }
    if (value) {
        while (value[n]) {
            /* The private environment response accepts the entire original
             * path domain. Larger values cannot equal a <=4096B profile path,
             * but are not silently truncated into an equal string. */
            if (n == 262144) return POOL_INVALID;
            ++n;
        }
    }
    uint64_t rc = (uint64_t)pc_map_grow(out, 32 + n, 262176);
    if (rc) return rc;
    pc_put(out->data, UINT64_C(0x3130564e454f5048)); /* HPOENV01 */
    pc_put(out->data + 8, value != NULL);
    pc_put(out->data + 16, n);
    pc_put(out->data + 24, 0);
    if (n) pc_copy(out->data + 32, value, n);
    *used = 32 + n;
    return 0;
}
static uint64_t profile_effect(struct profile_call *c) {
    if (c->work.capacity < CAP_WORK) return POOL_INVALID;
    uint64_t f[16];
    pc_copy(f, c->work.data + 256, sizeof(f));
    if (f[0] != CAP_ACTION || c->sequence == UINT64_MAX || f[1] != c->sequence + 1 ||
        f[3] || f[4] || f[5] || !pc_span(c->work.capacity, f[6], f[7])) return POOL_INVALID;
    for (unsigned i = 10; i < 16; ++i) if (f[i]) return POOL_INVALID;
    if (f[2] != 5 && !pc_span(c->work.capacity, f[8], f[9])) return POOL_INVALID;
#ifdef HIA_POOL_CAPABILITY_NATIVE_OBSERVED
    if (c->observer) c->observer(c->observer_context, 0, f, c->work.data, c->work.capacity);
    if (!pc_equal(f, c->work.data + 256, sizeof(f))) return POOL_INVALID;
#endif
    struct pool_native_result child = {0};
    struct pool_map copied = {0};
    uint64_t used = 0, rc = 0, action_result = 0;
    const void *source = NULL;
    int from_file = 0;
    switch (f[2]) {
        case 1: {
            if (f[6] != CAP_INPUT || f[7] < 192 || f[7] > 4288 || f[8] != CAP_TEMP || f[9] != 16777392)
                return POOL_INVALID;
            struct pool_file_native_images images = {c->images->file, c->images->policy,
                c->images->sha_stream, c->images->error_text, c->images->metadata};
            rc = runtime_pool_profile_file_run_native(&images, c->anchor,
                c->work.data + f[6], f[7], c->stop, &child);
            from_file = 1;
            break;
        }
        case 2:
            if (f[6] != CAP_INPUT || f[7] < 24 || f[7] > 262168 || f[8] != 1048576 || f[9] != 2097152)
                return POOL_INVALID;
            rc = profile_pure(c->images->specification, c->work.data + f[6], f[7],
                2097152, 2097152, 2621448, 2621448, &copied, &used);
            break;
        case 3: {
            if (f[6] != CAP_INPUT || f[7] < 32 || f[7] > 3180064 || f[8] != CAP_TEMP || f[9] != 3180032)
                return POOL_INVALID;
            struct pool_resolution_native_images images = {c->images->resolution,
                c->images->policy, c->images->error_text, c->images->metadata};
            rc = runtime_pool_system_resolution_run_native(&images, c->anchor,
                c->work.data + f[6], f[7], &child);
            break;
        }
        case 4:
            if (f[6] || f[7] || f[8] != CAP_TEMP || f[9] != 262176) return POOL_INVALID;
            rc = profile_environment(c->envp, &copied, &used);
            break;
        case 5:
            if (f[6] || f[7] || f[8] != CAP_WORK || f[9] != CAP_MAX_OUTPUT) return POOL_INVALID;
            rc = profile_hosts(c, &copied, &used);
            break;
        case 6: {
            if (f[6] != CAP_INPUT || f[7] < 64 || f[7] > 4160 || f[8] != CAP_TEMP || f[9] != 4240)
                return POOL_INVALID;
            struct pool_directory_native_images images = {c->images->directory,
                c->images->policy, c->images->error_text, c->images->metadata};
            rc = runtime_pool_profile_directory_run_native(&images, c->anchor,
                c->work.data + f[6], f[7], &child);
            break;
        }
        case 7:
            if (f[6] || f[7] || f[8] != CAP_TEMP || f[9] != 2097184) return POOL_INVALID;
            rc = profile_query_copy(c->query, 3, &copied, &used);
            break;
        case 8:
            if (f[6] != CAP_INPUT || f[7] < 64 || f[7] > 266304 || f[8] != 602112 || f[9] != 4096)
                return POOL_INVALID;
            rc = profile_pure(c->images->policy, c->work.data + f[6], f[7], 4096, 4096, 8, 8, &copied, &used);
            break;
        case 9: {
            if (f[6] || f[7] || f[8] != 606208 || f[9] != 24) return POOL_INVALID;
            uint64_t values[3] = {0, 0, 0};
            action_result = (uint64_t)pc_clock(&values[0], &values[1]);
            ++c->counts.current_calls;
            if (!action_result) {
                values[2] = c->stop ? __atomic_load_n(c->stop, __ATOMIC_ACQUIRE) : 0;
                pc_copy(c->work.data + f[8], values, sizeof(values));
                used = sizeof(values);
            }
            break;
        }
        case 10:
            if (f[6] != CAP_INPUT || f[7] != 16 || f[8] != 602112 || f[9] != 4096) return POOL_INVALID;
            rc = profile_pure(c->images->error_text, c->work.data + f[6], f[7], 4096, 4096, 8, 8, &copied, &used);
            break;
        default:
            return POOL_INVALID;
    }
    if (rc) goto done;
    if (child.bytes) {
        if (child.live_handles_at_terminal) { rc = POOL_INVALID; goto done; }
        source = child.bytes;
        used = child.extent;
        c->counts.effects += child.effects;
        if (from_file) {
            c->counts.reads += child.reads;
            c->counts.bytes_read += child.bytes_read;
            c->counts.sha_calls += child.sha_calls;
            c->counts.current_calls += child.current_calls;
        }
    } else if (copied.data) source = copied.data;
    if (used > f[9]) { rc = POOL_INVALID; goto done; }
    if (f[2] == 5 && used > c->work.capacity - CAP_WORK) {
        rc = (uint64_t)pc_map_grow(&c->work, CAP_WORK + used, CAP_MAX_WORK);
        if (rc) goto done;
    }
    if (!pc_span(c->work.capacity, f[8], used)) { rc = POOL_INVALID; goto done; }
    if (source && used) pc_copy(c->work.data + f[8], source, used);
    pc_put(c->work.data + 256 + 80, action_result);
    pc_put(c->work.data + 256 + 88, used);
    pc_put(c->work.data + 256, CAP_ACK);
    c->sequence = f[1];
    ++c->counts.effects;
#ifdef HIA_POOL_CAPABILITY_NATIVE_OBSERVED
    if (c->observer) c->observer(c->observer_context, 1,
        (const uint64_t *)(const void *)(c->work.data + 256), c->work.data, c->work.capacity);
#endif
done:
    if (child.bytes && pc_result_free(&child) != 0) rc = POOL_INVALID;
    pc_map_drop(&copied);
    return rc;
}
static uint64_t profile_run(struct profile_call *c) {
    for (;;) {
        uint64_t code = c->images->capability(c->input.data, c->input_bytes,
            c->output.data, c->output.capacity, c->work.data, c->work.capacity);
        if (code == POOL_CALL) {
            uint64_t rc = profile_effect(c);
            if (rc) return rc;
            continue;
        }
        if (code == POOL_GROW) {
            if (c->output.capacity < 32 || pc_word(c->output.data) != UINT64_C(0x3230305357524748) ||
                pc_word(c->output.data + 24)) return POOL_INVALID;
            uint64_t kind = pc_word(c->output.data + 8), need = pc_word(c->output.data + 16), rc;
            if (kind == 1) rc = (uint64_t)pc_map_grow(&c->work, need, CAP_MAX_WORK);
            else if (kind == 2) rc = (uint64_t)pc_map_grow(&c->output, need, CAP_MAX_OUTPUT);
            else if (kind == 3 && need == 0) return (uint64_t)-12;
            else return POOL_INVALID;
            if (rc) return rc;
            continue;
        }
        if (code < 256 || code > c->output.capacity || code > CAP_MAX_OUTPUT ||
            pc_word(c->output.data) != CAP_RESPONSE || pc_word(c->output.data + 8) > 1) return POOL_INVALID;
        c->counts.extent = code;
        return 0;
    }
}
static uint64_t profile_input(struct profile_call *c, uint64_t mode, uint64_t low, uint64_t high,
    const void *path, uint64_t n) {
    uint64_t rc = (uint64_t)pc_map_grow(&c->input, 64 + n, 262208);
    if (rc) return rc;
    c->input_bytes = 64 + n;
    uint64_t euid = (uint64_t)pc_syscall(107, 0, 0, 0, 0, 0, 0);
    if (euid > UINT32_MAX) return POOL_INVALID;
    pc_put(c->input.data, CAP_REQUEST);
    pc_put(c->input.data + 8, mode ? 2 : 1);
    pc_put(c->input.data + 16, mode);
    pc_put(c->input.data + 24, euid);
    pc_put(c->input.data + 32, n);
    pc_put(c->input.data + 40, low);
    pc_put(c->input.data + 48, high);
    pc_put(c->input.data + 56, 0);
    if (n) pc_copy(c->input.data + 64, path, n);
    return (uint64_t)pc_map_readonly(&c->input);
}
static uint64_t profile_create(const struct pool_profile_capability_native_images *images,
    const struct pool_profile_installed_query_capability *query, const char *const *envp,
    struct hia_runtime_statx_native_anchor *anchor, const void *path, uint64_t bytes,
    struct pool_profile_native **profile, struct pool_native_result *out
#ifdef HIA_POOL_CAPABILITY_NATIVE_OBSERVED
    , pool_profile_capability_observer observer, void *observer_context
#endif
) {
    if (!profile || *profile || !profile_empty(out) || !profile_images(images) || !profile_query(query) ||
        !envp || (!path && bytes) || bytes > 262144 ||
        (uintptr_t)path > UINTPTR_MAX - bytes || hia_runtime_statx_native_validate(anchor) != 0) return POOL_INVALID;
    struct profile_call c = {0};
    struct pool_map self = {0}, view = {0};
    c.images = images; c.query = query; c.envp = envp; c.anchor = anchor;
#ifdef HIA_POOL_CAPABILITY_NATIVE_OBSERVED
    c.observer = observer; c.observer_context = observer_context;
#endif
    uint64_t rc = profile_input(&c, 0, 0, 0, path, bytes);
    if (rc || (rc = (uint64_t)pc_map_grow(&c.work, CAP_WORK + 4096, CAP_MAX_WORK)) ||
        (rc = (uint64_t)pc_map_grow(&c.output, 256, CAP_MAX_OUTPUT)) || (rc = profile_run(&c))) goto done;
    if (pc_word(c.output.data + 8) == 0) {
        if ((rc = (uint64_t)pc_map_grow(&self, sizeof(struct pool_profile_native), sizeof(struct pool_profile_native))) ||
            (rc = (uint64_t)pc_map_grow(&view, c.counts.extent, CAP_MAX_OUTPUT))) goto done;
        pc_copy(view.data, c.output.data, c.counts.extent);
        if ((rc = (uint64_t)pc_map_readonly(&view)) || (rc = (uint64_t)pc_map_readonly(&c.work))) goto done;
        struct pool_profile_native *p = (void *)self.data;
        p->magic = CAP_MAGIC;
        p->self = (uint64_t)(uintptr_t)p;
        p->allocation = self;
        p->loaded = c.work;
        p->view = view;
        p->view_bytes = c.counts.extent;
        p->images = *images;
        p->query = *query;
        p->envp = envp;
        p->anchor = anchor;
        if (!profile_valid(p)) { rc = POOL_INVALID; goto done; }
        if ((rc = (uint64_t)pc_map_readonly(&self))) goto done;
        *profile = p;
        pc_zero(&self, sizeof(self)); pc_zero(&view, sizeof(view)); pc_zero(&c.work, sizeof(c.work));
    }
    *out = c.counts;
    pc_result_take(out, &c.output);
done:
    pc_map_drop(&self); pc_map_drop(&view); profile_call_drop(&c);
    return rc;
}
static uint64_t profile_verify(const struct pool_profile_native *p, uint64_t mode,
    uint64_t low, uint64_t high, const uint64_t *stop, struct pool_native_result *out
#ifdef HIA_POOL_CAPABILITY_NATIVE_OBSERVED
    , pool_profile_capability_observer observer, void *observer_context
#endif
) {
    if (!profile_valid(p) || !profile_empty(out) || mode < 1 || mode > 3 ||
        (mode == 1 && (low || high))) return POOL_INVALID;
    struct profile_call c = {0};
    c.images = &p->images; c.query = &p->query; c.envp = p->envp; c.anchor = p->anchor; c.stop = stop;
#ifdef HIA_POOL_CAPABILITY_NATIVE_OBSERVED
    c.observer = observer; c.observer_context = observer_context;
#endif
    uint64_t rc = profile_input(&c, mode, low, high, NULL, 0);
    if (rc || (rc = (uint64_t)pc_map_grow(&c.work, CAP_WORK, CAP_MAX_WORK)) ||
        (rc = (uint64_t)pc_map_grow(&c.output, 256, CAP_MAX_OUTPUT))) goto done;
    /* Only immutable Profile inputs are cloned. No output/host-size-dependent
     * scratch, outstanding action or mutable per-verifier state is shared. */
    pc_copy(c.work.data, p->loaded.data, 512);
    pc_copy(c.work.data + 270336, p->loaded.data + 270336, 1200);
    pc_copy(c.work.data + 274432, p->loaded.data + 274432, 6 * 4096);
    uint64_t spec = pc_word(p->loaded.data + 144);
    if (spec < 416 || spec > 2097152 || !pc_span(p->loaded.capacity, 1048576, spec)) { rc = POOL_INVALID; goto done; }
    pc_copy(c.work.data + 1048576, p->loaded.data + 1048576, spec);
    for (uint64_t i = 0; i < 2; ++i) {
        uint64_t n = pc_word(p->loaded.data + 160 + i * 8), at = 4194304 + i * 4194304;
        if (n < 64 || n > 3180032 || !pc_span(p->loaded.capacity, at, n)) { rc = POOL_INVALID; goto done; }
        pc_copy(c.work.data + at, p->loaded.data + at, n);
    }
    c.sequence = pc_word(c.work.data + 16);
    if ((rc = profile_run(&c))) goto done;
    *out = c.counts;
    pc_result_take(out, &c.output);
done:
    profile_call_drop(&c);
    return rc;
}

uint64_t runtime_pool_profile_create_native(const struct pool_profile_capability_native_images *i,
    const struct pool_profile_installed_query_capability *q, const char *const *envp,
    struct hia_runtime_statx_native_anchor *anchor, const void *path, uint64_t n,
    struct pool_profile_native **profile, struct pool_native_result *out) {
    return profile_create(i, q, envp, anchor, path, n, profile, out
#ifdef HIA_POOL_CAPABILITY_NATIVE_OBSERVED
        , NULL, NULL
#endif
    );
}
uint64_t runtime_pool_profile_verify_native(const struct pool_profile_native *p,
    uint64_t mode, uint64_t low, uint64_t high, const uint64_t *stop, struct pool_native_result *out) {
    return profile_verify(p, mode, low, high, stop, out
#ifdef HIA_POOL_CAPABILITY_NATIVE_OBSERVED
        , NULL, NULL
#endif
    );
}
uint64_t runtime_pool_profile_view_native(const struct pool_profile_native *p, const void **out, uint64_t *used) {
    if (out) *out = NULL;
    if (used) *used = 0;
    if (!out || !used || !profile_valid(p)) return POOL_INVALID;
    *out = p->view.data; *used = p->view_bytes;
    return 0;
}
uint64_t runtime_pool_profile_free_native(struct pool_profile_native *p) {
    if (!p) return 0;
    if (!profile_valid(p)) return POOL_INVALID;
    struct pool_map work = p->loaded, view = p->view, self = p->allocation;
    pc_map_drop(&work); pc_map_drop(&view); pc_map_drop(&self);
    return 0;
}
uint64_t runtime_pool_profile_result_free_native(struct pool_native_result *out) { return pc_result_free(out); }
#ifdef HIA_POOL_CAPABILITY_NATIVE_OBSERVED
uint64_t runtime_pool_profile_create_observed_native(const struct pool_profile_capability_native_images *i,
    const struct pool_profile_installed_query_capability *q, const char *const *envp,
    struct hia_runtime_statx_native_anchor *anchor, const void *path, uint64_t n,
    struct pool_profile_native **profile, struct pool_native_result *out,
    pool_profile_capability_observer observer, void *context) {
    return profile_create(i, q, envp, anchor, path, n, profile, out, observer, context);
}
uint64_t runtime_pool_profile_verify_observed_native(const struct pool_profile_native *p,
    uint64_t mode, uint64_t low, uint64_t high, const uint64_t *stop, struct pool_native_result *out,
    pool_profile_capability_observer observer, void *context) {
    return profile_verify(p, mode, low, high, stop, out, observer, context);
}
#endif
