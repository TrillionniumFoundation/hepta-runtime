/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Private installed-controller helper acquisition; no environment fallback.
 */
#ifndef HIA_OBSERVATION_STATUS_HELPERS_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_STATUS_HELPERS_NATIVE_BRIDGE_H
#include <stdint.h>

/* One instance belongs to the process's actual startup publication cell.
 * Neither the cell, policy pointer nor this capability is a public JSON value.
 * The cell and immutable startup mapping outlive this capability and all loans.
 * Create once at startup; do not create independent per-request caches.
 */
void *runtime_observation_status_helpers_new(void *policy_image, void **installed_cell);

/* Roles: 0 poll, 1 witness, 2 terminal, 3 lifecycle, 4 raw receipt.
 * selected() means installed image selection only; the caller retains the
 * original job-key selection predicate. No FD is acquired by selected().
 * acquire() uses independent sticky success/failure slots for roles 0..3.
 * Role 4 makes a new owned clone on every successful call.
 * Both return 112 or the full zero-extended INVALID/SHORT/RESOURCE status.
 * On boundary error the caller's complete output prefix remains unchanged.
 */
uint64_t runtime_observation_status_helpers_selected(void *capability, uint64_t role,
                                                    void *output, uint64_t capacity);
uint64_t runtime_observation_status_helpers_acquire(void *capability, uint64_t role,
                                                   void *output, uint64_t capacity);

struct runtime_observation_status_helper_result {
    uint64_t magic;             /* PJSFR001 */
    uint64_t effect;            /* zero in every delivered result */
    uint64_t selected;          /* 0/1 installed role presence */
    uint64_t outcome;           /* 0 success, 1 absent, 2 original fcntl error */
    uint64_t fd;                /* INT_MAX-bounded, or UINT64_MAX */
    uint64_t ownership;         /* 0 none, 1 cache loan, 2 caller-owned */
    uint64_t error;             /* original positive errno, or zero */
    uint64_t cache_commit;      /* HIA decision: 0 none, 1 success, 2 failure */
    uint64_t error_context;     /* 0 none, 1 Poll, 2 Terminal, 3 Lifecycle */
    uint64_t source_fd;         /* UINT64_MAX in delivered result */
    uint64_t epoch;             /* borrowed actual startup mapping address */
    uint64_t role;
    uint64_t action;            /* 1 selection, 2 cached/absent, 3 dup result */
    uint64_t reserved;
};

/* Free only at process teardown, after all calls and borrowed loans finish.
 * Closes each successful cache clone once, never the startup source FD or any
 * role-4 caller-owned clone. There is no reset operation for sticky failures.
 */
uint64_t runtime_observation_status_helpers_free(void *capability);
#endif
