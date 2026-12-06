// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_POSTSPAWN_NATIVE_BRIDGE_H
#define HIA_POOL_POSTSPAWN_NATIVE_BRIDGE_H
#include "pool_owned_child_native_bridge.h"

/* A private scheduler loan for the original two biased select expressions.
 * It borrows this request's actual cancellation token and the same pool stop
 * token. It may not be built from public flags or manufacture Pending.
 * selection_new constructs the two cancellation futures and the original
 * absolute Sleep (kind 1), or timeout delay (kind 2), without polling them.
 * selection_drop retires those registrations and timer; the Child FIFO waiter
 * is separately retired through the exact borrowed Child capability.
 * poll_budget is the actual select! poll_budget_available observation. It
 * returns 0 only for that scheduler Pending, 1 when polling may continue.
 * cancel_poll/stop_poll/timer_poll return 0 Pending, 1 Ready. Timer's
 * unconstrained bit has the original timeout budget-before/after meaning.
 * All callbacks return complete u64 values. selection_new is failure-atomic:
 * any nonzero return leaves no registration or timer for this key, including
 * failures after partial construction (the producer must roll those back).
 * The carrier marks the selection active only after a successful zero return.
 * Each successful new has exactly one successful drop, including cancellation.
 * A failed selection_drop keeps the complete active record available to retry.
 */
struct pool_postspawn_scheduler {
    void *context;
    uint64_t (*is_cancelled)(void *);
    uint64_t (*is_stopped)(void *);
    uint64_t (*selection_new)(void *,const void *,uint64_t kind,uint64_t deadline_low,uint64_t deadline_high);
    uint64_t (*selection_drop)(void *,const void *);
    uint64_t (*poll_budget)(void *,const void *);
    uint64_t (*cancel_poll)(void *,const void *);
    uint64_t (*stop_poll)(void *,const void *);
    uint64_t (*timer_poll)(void *,const void *,uint64_t unconstrained);
};

/* These three producer-only functions are appended to the COMPLETE original
 * OwnedChild C translation unit by the checked projection. No original method
 * is changed. A loan increments its existing requests count and must outlive
 * all pointers returned here. The registry's quiescent teardown contract still
 * applies; this count is not an Arc concurrent-last-reference implementation.
 */
uint64_t runtime_pool_owned_child_postspawn_loan_native(struct pool_owned_child_native *,
    const struct pool_owned_child_images **,struct hia_runtime_statx_native_anchor **,
    const struct pool_owned_child_capability **,uint64_t *signal_fd_present);
uint64_t runtime_pool_owned_child_postspawn_reaped_native(struct pool_owned_child_native *);
uint64_t runtime_pool_owned_child_postspawn_release_native(struct pool_owned_child_native *);

struct pool_postspawn_native_request;

/* Start an UNPOLLED original wait_empty_argv. The actual private registry
 * supplies a successful owned ProcessIdentity result from its first locked
 * observation, exact expected argv bytes, and the actual Profile SSH inode.
 * No public PID/FD/identity/callback is accepted. This owner borrows the actual
 * OwnedChild and obtains its Child, images and anchor through the loan above.
 * It copies the initial identity and expected bytes, never resets the anchor,
 * never refreshes the absolute deadline and never signals or closes the child.
 */
uint64_t runtime_pool_postspawn_new_native(pool_image,
    struct pool_owned_child_native *,const struct pool_postspawn_scheduler *,
    const struct pool_native_result *initial_identity,const void *expected,uint64_t expected_bytes,
    uint64_t ssh_dev,uint64_t ssh_ino,uint64_t deadline_low,uint64_t deadline_high,
    struct pool_postspawn_native_request **);
uint64_t runtime_pool_postspawn_poll_native(struct pool_postspawn_native_request *);
uint64_t runtime_pool_postspawn_result_native(const struct pool_postspawn_native_request *,const void **,uint64_t *);
uint64_t runtime_pool_postspawn_drop_native(struct pool_postspawn_native_request *);
uint64_t runtime_pool_postspawn_free_native(struct pool_postspawn_native_request *);

/* HPOPSR01 logical return is 128, full extent is 128 + identity_bytes + diag.
 * Header u64s: magic,outcome(0success/1error),terminal,identity_bytes,
 * error_origin(0none/1literal/2io/3identity/4lock-deadline),errno,diag_bytes,
 * sequence,identity_error_kind,then seven reserved zeros.
 * Successful identity bytes are a complete HPOIR001 success frame. Errors
 * contain neither identity nor terminal authority, and keep the full original
 * diagnostic. The carrier does not claim native typed-anyhow equivalence.
 * Drop retires this select/timer and this queued/acquired FIFO guard only.
 * Free then releases the OwnedChild loan, after all copied output is consumed.
 */
#endif
