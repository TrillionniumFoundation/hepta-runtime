/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_OBSERVATION_DIRECT_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_DIRECT_NATIVE_BRIDGE_H
#include <stdint.h>

/* Internal native capabilities. The caller holds the same process-owned hub
 * created by runtime_read_hub_create; public JSON cannot construct one.
 * A request is a separate, completely zeroed 4096-byte region. It cannot be
 * reused before reset, or reset while an output loan remains live.
 * The constructor and all original actor/lifecycle code remain unchanged. */
int64_t runtime_observation_direct_environment_native(
    void *shared_read_hub, const unsigned char **bytes,
    uint64_t *extent, uint64_t *entry_count);
int64_t runtime_observation_direct_start_native(
    void *request, void *shared_read_hub,
    const unsigned char *hia_command_result, uint64_t result_extent,
    uint64_t original_deadline_low, uint64_t original_deadline_high);
int64_t runtime_observation_direct_poll_native(void *request);
int64_t runtime_observation_direct_drop_native(void *request);
int64_t runtime_observation_direct_reset_native(void *request);

/* Poll returns 1 pending, 0 complete, or the original negative error.
 * A completed request exposes the original owned HRSCAP01 span at offsets
 * 224 (pointer), 232 (capacity), 448 (extent). Its loan ends before reset.
 * Drop releases exactly this caller. The original actor retains ownership
 * through cancellation and actual reap; drop is not a join receipt.
 * Environment bytes remain borrowed from the original hub, including their
 * non-UTF-8 bytes and original ordering. Empty returns NULL/0/0.
 * Start never reads the clock or extends/replaces the caller's u128 deadline.
 * These functions cover the default direct operation, with no entry guard.
 * Pool admission and its distinct lifecycle are not accepted here. */
#endif
