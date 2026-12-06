/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_OBSERVATION_LEGACY_STATUS_HELPERS_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_LEGACY_STATUS_HELPERS_NATIVE_BRIDGE_H
#include <stdint.h>

typedef uint64_t (*hia_legacy_helper_image)(const void *,uint64_t,void *,uint64_t,void *,uint64_t);
struct hia_legacy_helper_images {
    hia_legacy_helper_image policy,sha256,metadata;
};

/* One private process instance. Borrow the same installed status5 capability
 * and the unique shared statx anchor; neither is copied, reset or freed here.
 * envp is the actual initial process environment. Its array and strings remain
 * immutable and alive for the complete capability lifetime. No public JSON
 * parameter can change the installed epoch; its original capability remains
 * alive with the same published mapping for this complete lifetime. No public
 * parameter can supply envp, an image, a descriptor, an anchor or this cap.
 * Installed roles delegate to the original status5 cache. Only absent roles
 * 0..3 use their independent environment-admission success/failure cache.
 * Role 4 always delegates to installed status5 and remains an owned clone.
 */
void *runtime_observation_legacy_helpers_new_native(const struct hia_legacy_helper_images *,
    void *installed_status5,const char *const *initial_envp,void *shared_statx_anchor);

/* Roles: 0 poll, 1 witness, 2 terminal, 3 lifecycle, 4 raw receipt.
 * Selection excludes the original job-key predicate, which the status HIA
 * scheduler retains. Return 128 or a complete zero-extended private error.
 * A boundary error leaves the caller's full output prefix unchanged.
 */
uint64_t runtime_observation_legacy_helpers_selected_native(void *,uint64_t,void *,uint64_t);
uint64_t runtime_observation_legacy_helpers_acquire_native(void *,uint64_t,void *,uint64_t);

struct hia_legacy_helper_result {
    uint64_t magic;             /* PJSER001 */
    uint64_t operation;         /* 1 selected, 2 acquire */
    uint64_t role;
    uint64_t selected;          /* installed OR initial PATH/SHA presence */
    uint64_t source;            /* 0 absent selection, 1 installed, 2 env */
    uint64_t outcome;           /* 0 success/selection, 1 admission failure */
    uint64_t fd;                /* UINT64_MAX or a valid nonnegative FD */
    uint64_t ownership;         /* 0 none, 1 cache loan, 2 caller-owned */
    uint64_t error_kind;        /* 0 none; see the closed classes below */
    uint64_t error_number;      /* original errno only for kind 6 */
    uint64_t installed_epoch;   /* the same actual published mapping */
    uint64_t env_commit;        /* 0 none, 1 success, 2 failure */
    uint64_t action;            /* 1 selected, 2 cached, 3 fresh acquisition */
    uint64_t installed_commit;  /* original status5 commit, never copied here */
    uint64_t reserved0,reserved1;
};
/* Error kinds preserve the original earliest admission error:
 * 1 missing image; 2 nonabsolute path; 3 missing/non-UTF8 digest;
 * 4 nonregular file; 5 empty/oversize/digest mismatch; 6 original I/O errno;
 * 7 original WriteZero; 8 absent installed-only raw receipt.
 * The HIA caller supplies the original role-specific error context, retaining
 * the complete Poll admission string and the original errno Display owner.
 */

/* Quiescent process teardown only, after every call and cache loan finishes.
 * Close only successful environment cache FDs. Do not free borrowed owners or
 * any role-4 owned clone already returned to its caller. There is no reset.
 */
uint64_t runtime_observation_legacy_helpers_free_native(void *);
#endif
