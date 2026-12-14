// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_CONTROLLER_RELEASE_NATIVE_BRIDGE_H
#define HIA_CONTROLLER_RELEASE_NATIVE_BRIDGE_H
#include "statx_metadata_native_bridge.h"
struct hia_release_text_images { hia_runtime_byte_image project,capture,sha256,error; };
struct hia_release_text_view { const void *bytes;uint64_t count,epoch,role; };
struct hia_release_text_trace { uint64_t sequence,action,code,extra; };
struct hia_release_text_cache;
/* The actual startup publication cell, metadata owner and one process anchor
 * remain alive until this cache is retired. Public JSON cannot select them.
 * Eight private role mutexes serialize first capture. Every successful view
 * borrows the same immutable role mapping until cache retirement. A query or
 * view loan must never overlap retirement of the cache or installed release.
 * Native domain: Linux x86-64, LP64, 4096-byte pages; no libc or static RW data.
 */
struct hia_release_text_cache *runtime_controller_release_cache_new_text(void **installed_cell,
    hia_runtime_byte_image metadata,struct hia_runtime_statx_native_anchor *);
void runtime_controller_release_cache_free_text(struct hia_release_text_cache *);
uint32_t runtime_controller_release_text(const struct hia_release_text_images *,
    struct hia_release_text_cache *,uint64_t action,uint64_t role,const void *expected,
    void *result,uint64_t capacity,struct hia_release_text_view *,
    struct hia_release_text_trace *,uint64_t trace_capacity,uint64_t *trace_used);
#endif
