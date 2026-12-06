// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_SYSTEM_RESOLUTION_NATIVE_BRIDGE_H
#define HIA_POOL_SYSTEM_RESOLUTION_NATIVE_BRIDGE_H
#include "pool_profile_native_support.h"
struct pool_resolution_native_images { pool_image resolution, policy, error_text, metadata; };
/* The original HIA chooses only its fixed Shell and Refusal entries. The
 * result has the common owned guarded mapping. Diagnostic count positions
 * reads/bytes_read/sha_calls/current_calls mean opens/stats/readlinks/closes
 * for this resolver, retaining the old resolver's exact first 64-byte layout. */
uint64_t runtime_pool_system_resolution_run_native(const struct pool_resolution_native_images *,
    struct hia_runtime_statx_native_anchor *, const void *, uint64_t, struct pool_native_result *);
uint64_t runtime_pool_system_resolution_result_free_native(struct pool_native_result *);
#ifdef HIA_POOL_RESOLUTION_NATIVE_OBSERVED
typedef void (*pool_resolution_native_observer)(void *, int, const uint64_t *, unsigned char *, uint64_t);
/* Test-only hooks use raw Linux return values: errors are -errno, not TLS.
 * They are absent from the production native image and cannot select an entry. */
struct pool_resolution_native_syscalls {
    long (*openat_call)(void *, int, const char *, int);
    long (*readlinkat_call)(void *, int, const char *, char *, uint64_t);
};
uint64_t runtime_pool_system_resolution_run_observed_native(const struct pool_resolution_native_images *,
    struct hia_runtime_statx_native_anchor *, const void *, uint64_t, struct pool_native_result *,
    pool_resolution_native_observer, void *, const struct pool_resolution_native_syscalls *, void *);
#endif
#endif
