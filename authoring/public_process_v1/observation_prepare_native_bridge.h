// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_OBSERVATION_PREPARE_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_PREPARE_NATIVE_BRIDGE_H
#include "controller_release_native_bridge.h"
struct hia_prepare_text_images {
    hia_runtime_byte_image prepare,admission,wire;
    struct hia_release_text_images release;
};
struct hia_prepare_text_trace { uint64_t sequence,child,code,file_effects; };
/* One synchronous preparation. A successful image remains borrowed from the
 * actual installed release cache. The enclosing transport owns its original
 * absolute deadline across this call and later I/O; no deadline is created or
 * reset here. Request-short rollback leaves successful immutable cache entries
 * alive, as in the original carrier. The caller retains the cache for the loan.
 */
uint32_t runtime_observation_prepare_text(const struct hia_prepare_text_images *,
    struct hia_release_text_cache *,const void *input,uint64_t bytes,
    void *result,uint64_t capacity,struct hia_release_text_view *,
    struct hia_prepare_text_trace *,uint64_t trace_capacity,uint64_t *trace_used);
#endif
