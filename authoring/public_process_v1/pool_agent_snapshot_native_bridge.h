// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_AGENT_SNAPSHOT_NATIVE_BRIDGE_H
#define HIA_POOL_AGENT_SNAPSHOT_NATIVE_BRIDGE_H
#include "pool_profile_directory_native_bridge.h"

struct pool_agent_native_images {
    pool_image agent, directory, policy, sha_stream, error_text, metadata;
};
struct pool_agent_native_request;
#define POOL_AGENT_WAIT UINT64_C(0xffffffdf)
/* Private capability ABI, Linux x86-64. No public JSON may supply images,
 * anchor or a request pointer. Startup lends its unique process statx anchor.
 * HPOASQ01: magic, absolute CLOCK_MONOTONIC nanosecond deadline low/high,
 * UTF-8 path length, four zero words, complete path bytes. The path is copied
 * and made read-only. The original HIA path admission runs before the timer.
 * All calls on a request are serialized; free requires no active poll/result.
 * Dropping a pending lookup closes its one socket and has no queue ticket or
 * Activity/freeze effect. This leaf grants no pool startup capability.
 */
uint64_t runtime_pool_agent_snapshot_new_native(const struct pool_agent_native_images *,
    struct hia_runtime_statx_native_anchor *, const void *, uint64_t,
    struct pool_agent_native_request **);
/* WAIT is produced only after an incomplete inner readiness/cooperative
 * operation and the same absolute timer check. Otherwise returns the complete
 * result extent (192..4288), or INVALID for an unadmitted/mechanical failure.
 * Re-poll of a completed request returns the same result without new effects.
 */
uint64_t runtime_pool_agent_snapshot_poll_native(struct pool_agent_native_request *);
/* Synchronous immutable borrow, valid until free. Success returns full extent;
 * rejection clears both outputs. HPOASR01 is 192 bytes plus diagnostic:
 * +8 kind 0 success /1 ordinary authority /2 AgentLookupDeadline;
 * +16 original errno or zero; +24 diagnostic length; +32 sign-extended i32 pid;
 * +40 uid; +48 gid; +56 zero; +64 original 80-byte Stamp; +144 SHA256 keys;
 * +176/+184 zero. Error replies zero all identity fields. Kind 2 is exclusively
 * the lookup timer and retains the original Elapsed source in its diagnostic.
 */
uint64_t runtime_pool_agent_snapshot_result_native(struct pool_agent_native_request *,
    const void **, uint64_t *);
uint64_t runtime_pool_agent_snapshot_free_native(struct pool_agent_native_request *);

#ifdef HIA_POOL_AGENT_NATIVE_OBSERVED
/* Test-only mechanical observations. Before an action, returning 1 supplies a
 * scripted reply in action+80/+88 instead of executing the effect; after an
 * actual action the callback may test malformed acknowledgements. No observer
 * code or writable static state is present in production. */
typedef uint64_t (*pool_agent_native_observer)(void *, uint64_t, const uint64_t *, void *, uint64_t);
uint64_t runtime_pool_agent_snapshot_new_observed_native(const struct pool_agent_native_images *,
    struct hia_runtime_statx_native_anchor *, const void *, uint64_t,
    struct pool_agent_native_request **, pool_agent_native_observer, void *);
#endif
#endif
