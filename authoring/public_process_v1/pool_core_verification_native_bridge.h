// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_CORE_VERIFICATION_NATIVE_BRIDGE_H
#define HIA_POOL_CORE_VERIFICATION_NATIVE_BRIDGE_H
#include "pool_private_root_native_bridge.h"
#include "pool_agent_snapshot_native_bridge.h"
#include "pool_validation_native_bridge.h"

struct pool_core_verification_images {
    pool_image core, validation;
    struct pool_agent_native_images agent;
};
struct pool_core_verification_native;
struct pool_core_verification_request;
struct pool_core_select_capability {
    void *context;
    /* poll_budget is the original cooperative scheduler observation: 0 means
     * actual budget Pending, 1 means polling may proceed. It is checked before
     * BOTH validation's biased and agent's non-biased selects on every poll.
     * A Pending result must not poll a child, observe stop, or draw a start. */
    uint64_t (*poll_budget)(void *);
    /* One original Tokio non-biased select start observation per eligible poll:
     * 0 agent first, 1 stop first. A private scheduler supplies this capability;
     * it must never be selected from public request bytes. */
    uint64_t (*start_branch)(void *);
};

/* All capabilities are borrowed for the entire Core lifetime. Root must be
 * created from this identical Profile and metadata anchor; a whole-TU derived
 * private getter checks this, without changing the published Root source.
 * stop is the one real pool cancellation cell (atomic u64, only 0/1).
 * serial is a once-initialized nonresetting private generation capability.
 * Profile's query capability must serialize enter/query/full-copy/leave with
 * ALL users of that same installed engine, including blocking workers.
 * Core never creates a substitute Profile, Root, agent identity, or query lock.
 */
uint64_t runtime_pool_core_verification_new_native(
    const struct pool_core_verification_images *, const struct pool_profile_native *,
    struct pool_private_root_native *, struct hia_runtime_statx_native_anchor *,
    _Atomic uint64_t *stop, struct pool_validation_native_serial *,
    const struct pool_core_select_capability *, struct pool_core_verification_native **);

/* op0 performs the original initialize identity prefix: files(unchecked),
 * Root, then actual agent_snapshot(now+5s), then the OnceLock binding. It is
 * exclusive; initialization's effective SSH and subsequent Lifecycle checks
 * remain the outer owner's responsibility. op1=Core.verify_files,
 * op2=verify_request_profile, op3=verify_profile(Lifecycle).
 * Only ops1..3 take an original absolute monotonic u128 deadline. A request
 * never resets that budget. Agent lookups use min(deadline,now+2s).
 * start allocates an unpolled future; no authority work begins until poll.
 */
uint64_t runtime_pool_core_verification_start_native(struct pool_core_verification_native *,
    uint64_t op,uint64_t deadline_low,uint64_t deadline_high,struct pool_core_verification_request **);
uint64_t runtime_pool_core_verification_poll_native(struct pool_core_verification_request *);
uint64_t runtime_pool_core_verification_result_native(const struct pool_core_verification_request *,const void **,uint64_t *);
uint64_t runtime_pool_core_verification_drop_native(struct pool_core_verification_request *);
uint64_t runtime_pool_core_verification_free_request_native(struct pool_core_verification_request *);
uint64_t runtime_pool_core_verification_free_native(struct pool_core_verification_native *);

/* Nonblocking owner observations for retained worker shutdown. poll returns
 * WAIT=0xffffffdf only for an actual pending worker/agent or the private
 * scheduler's actual cooperative-budget Pending observation; terminal results
 * are HPCVR001 64+diagnostic bytes: eight u64 words are magic, operation,
 * kind (0 ok/1 ordinary/2 AgentLookupDeadline), explicit freeze requested,
 * diagnostic length, final HIA sequence, zero, zero. Successful kind0 has
 * no diagnostic. Request AgentLookupDeadline preserves its exact type.
 * Drop never freezes a pending agent-only future. A dropped worker future
 * keeps its real Completion/Activity lease until the worker returns; the
 * original validation HIA decides freeze and ticket retirement. Core free
 * returns BUSY while any request, worker, or returned OwnerTicket remains.
 * No raw worker may call libc/TLS, Python, or unwind. Native resource/ABI
 * faults are separate return codes and never fabricated Rust success.
 */
uint64_t runtime_pool_core_verification_snapshot_native(struct pool_core_verification_native *,uint64_t *active,uint64_t *stopped);
int runtime_pool_core_verification_wake_fd_native(const struct pool_core_verification_native *);
uint64_t runtime_pool_private_root_core_identity_native(const struct pool_private_root_native *,const struct pool_profile_native *,const struct hia_runtime_statx_native_anchor *);
#endif
