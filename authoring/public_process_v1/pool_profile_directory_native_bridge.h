// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_PROFILE_DIRECTORY_NATIVE_BRIDGE_H
#define HIA_POOL_PROFILE_DIRECTORY_NATIVE_BRIDGE_H
#include "pool_profile_native_support.h"
struct pool_directory_native_images { pool_image directory, policy, error_text, metadata; };
/* mode0 is original private_directory; mode1/2 are strict/forwarded socket
 * stamps. The complete HPODQ001 frame is HIA-owned, with no external FD. */
uint64_t runtime_pool_profile_directory_run_native(const struct pool_directory_native_images *,
    struct hia_runtime_statx_native_anchor *, const void *, uint64_t, struct pool_native_result *);
uint64_t runtime_pool_profile_directory_result_free_native(struct pool_native_result *);
#ifdef HIA_POOL_DIRECTORY_NATIVE_OBSERVED
typedef void (*pool_directory_native_observer)(void *, uint64_t, const uint64_t *, void *, uint64_t);
uint64_t runtime_pool_profile_directory_run_observed_native(const struct pool_directory_native_images *,
    struct hia_runtime_statx_native_anchor *, const void *, uint64_t, struct pool_native_result *,
    pool_directory_native_observer, void *);
#endif
#endif
