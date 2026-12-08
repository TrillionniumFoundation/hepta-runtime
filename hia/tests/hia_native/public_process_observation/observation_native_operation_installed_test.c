/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
 * TEST ONLY. Expose the unchanged native startup/release/preparation APIs to
 * their original ctypes gate. One externally owned anchor and actual startup
 * publication cell are shared. The actor remains an explicit endpoint fixture;
 * its captured input is executed by the original physical typed-entry check.
 */
#define OPERATION_TEST_ACTUAL_PREPARE 1
#include "observation_native_operation_test_effects.c"
#include "controller_startup_native_bridge.h"
#include "observation_prepare_native_bridge.h"

static hia_runtime_byte_image installed_metadata;
static struct hia_runtime_statx_native_anchor *installed_anchor;

int operation_installed_anchor_init(struct hia_runtime_statx_native_anchor *anchor)
{
    return hia_runtime_statx_native_init(anchor);
}
int operation_installed_bind(hia_runtime_byte_image metadata,
    struct hia_runtime_statx_native_anchor *anchor)
{
    (void)word; /* The complete included fixture retains its original helpers. */
    if (!metadata || !anchor || installed_metadata ||
        hia_runtime_statx_native_validate(anchor)) return 1;
    installed_metadata = metadata;
    installed_anchor = anchor;
    return 0;
}
int operation_installed_anchor_state(uint64_t *state)
{
    return hia_runtime_statx_native_load(installed_anchor, state);
}
int operation_installed_capture_result(const void *out, uint64_t out_bytes,
    const void *err, uint64_t err_bytes, uint64_t exit_status)
{
    if (!observed.active || (!out && out_bytes) || (!err && err_bytes)) return 1;
    configured.stdout_bytes = out;
    configured.stdout_count = out_bytes;
    configured.stderr_bytes = err;
    configured.stderr_count = err_bytes;
    configured.exit_status = exit_status;
    configured.reason = configured.error = 0;
    return 0;
}

uint32_t runtime_controller_startup_native(const struct hia_startup_text_images *images,
    const void *in, uint64_t bytes, void *out, uint64_t capacity, void **cell,
    struct hia_startup_text_mapping *mapping, struct hia_startup_text_trace *trace,
    uint64_t trace_capacity, uint64_t *used, const struct hia_startup_text_process *process)
{
    return runtime_controller_startup_text(images, in, bytes, out, capacity, cell,
        mapping, trace, trace_capacity, used, process);
}
void runtime_controller_startup_unmap(struct hia_startup_text_mapping *mapping)
{
    runtime_controller_startup_unmap_text(mapping);
}
void *runtime_controller_release_cache_new(void **cell)
{
    return runtime_controller_release_cache_new_text(cell, installed_metadata, installed_anchor);
}
void runtime_controller_release_cache_free(struct hia_release_text_cache *cache)
{
    runtime_controller_release_cache_free_text(cache);
}
uint32_t runtime_controller_release_native(const struct hia_release_text_images *images,
    struct hia_release_text_cache *cache, uint64_t action, uint64_t role,
    const void *expected, void *out, uint64_t capacity, struct hia_release_text_view *view,
    struct hia_release_text_trace *trace, uint64_t trace_capacity, uint64_t *used)
{
    return runtime_controller_release_text(images, cache, action, role, expected,
        out, capacity, view, trace, trace_capacity, used);
}
uint32_t runtime_observation_prepare_native(const struct hia_prepare_text_images *images,
    struct hia_release_text_cache *cache, const void *in, uint64_t bytes, void *out,
    uint64_t capacity, struct hia_release_text_view *view, struct hia_prepare_text_trace *trace,
    uint64_t trace_capacity, uint64_t *used)
{
    return runtime_observation_prepare_text(images, cache, in, bytes, out, capacity,
        view, trace, trace_capacity, used);
}
