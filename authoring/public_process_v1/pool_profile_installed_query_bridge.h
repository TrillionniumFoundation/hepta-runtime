/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_POOL_PROFILE_INSTALLED_QUERY_BRIDGE_H
#define HIA_POOL_PROFILE_INSTALLED_QUERY_BRIDGE_H
#include <stdint.h>
/* The pointer is the actual installed extra engine. Only original private
 * operations 3 (lazy policy digest) and 16 (complete typed arena) are accepted.
 * The entire u64 machine result and current slot-11 descriptor are validated
 * before publication. Output is a serial loan until the next config query;
 * the Profile owner consumes/copies it before any yield. No public selector or
 * caller snapshot grants this capability. Original owner growth is unchanged. */
uint32_t runtime_pool_profile_installed_config_query(void *installed_engine,
    const void *wire, uint64_t bytes, const void **borrowed, uint64_t *used);
#endif
