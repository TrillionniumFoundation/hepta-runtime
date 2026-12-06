// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_PROFILE_FILE_NATIVE_BRIDGE_H
#define HIA_POOL_PROFILE_FILE_NATIVE_BRIDGE_H
#include "pool_profile_native_support.h"
struct pool_file_native_images { pool_image file, policy, sha_stream, error_text, metadata; };
/* Private synchronous call. The source is copied into a guarded read-only
 * mapping. Stop and the one process metadata anchor remain borrowed through
 * the complete call, including a retained validation worker. Only the HIA
 * image selects paths, accepts stamps/digests and decides expiry/cancellation.
 * out is an empty, zero-initialized result; free releases its owned mapping. */
uint64_t runtime_pool_profile_file_run_native(const struct pool_file_native_images *,
    struct hia_runtime_statx_native_anchor *, const void *, uint64_t,
    const uint64_t *stop, struct pool_native_result *out);
uint64_t runtime_pool_profile_file_result_free_native(struct pool_native_result *);
#ifdef HIA_POOL_FILE_NATIVE_OBSERVED
typedef void (*pool_file_native_observer)(void *, uint64_t, const uint64_t *, void *, uint64_t);
uint64_t runtime_pool_profile_file_run_observed_native(const struct pool_file_native_images *,
    struct hia_runtime_statx_native_anchor *, const void *, uint64_t,
    const uint64_t *, struct pool_native_result *, pool_file_native_observer, void *);
#endif
#endif
