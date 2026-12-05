// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_VALIDATION_CARRIER_H
#define HIA_POOL_VALIDATION_CARRIER_H
#include "pool_profile_file_carrier.h"
#include <stdint.h>

struct hia_pool_validation_owner;
struct hia_pool_validation_handle { uint64_t generation, ticket; };
struct hia_pool_validation_call {
    const _Atomic uint64_t *stop;
    uint64_t deadline_low, deadline_high;
    struct hia_pool_validation_handle handle;
};
struct hia_pool_validation_error {
    uint64_t status; /* 0 success, 1 original child error, 2 executor unwind */
    unsigned char *bytes; /* malloc-owned exact child diagnostic */
    uint64_t extent;
};
typedef int (*hia_pool_validation_check)(void *, const struct hia_pool_validation_call *,
                                        struct hia_pool_validation_error *);
struct hia_pool_validation_work {
    void *context;
    hia_pool_validation_check worker_full;
    hia_pool_validation_check owner_full;
    hia_pool_validation_check owner_boundary;
    void (*release_context)(void *);
};
struct hia_pool_validation_event { unsigned char *bytes; uint64_t extent; };

/* Private component ABI. A service-owned profile must supply the actual native
 * verifier callbacks and own their context. This API is not a public profile
 * factory and accepts no caller configuration snapshot. Context ownership moves
 * into submit on success; a mechanical submit failure leaves it with the caller.
 * HIA decides all leases, phases, frozen state and acceptance. The carrier only
 * schedules real blocking work, observes time/stop, and dispatches those effects.
 * An owner is never reset. Destroy is possible only after its real work and all
 * returned tickets have retired; callers must keep the owner alive until then. */
struct hia_pool_validation_owner *hia_pool_validation_create(hia_pool_image);
int hia_pool_validation_destroy(struct hia_pool_validation_owner *);
int hia_pool_validation_submit(struct hia_pool_validation_owner *,
    const struct hia_pool_validation_work *, uint64_t, uint64_t,
    struct hia_pool_validation_handle *, struct hia_pool_validation_event *);
int hia_pool_validation_poll(struct hia_pool_validation_owner *,
    struct hia_pool_validation_handle, struct hia_pool_validation_event *);
int hia_pool_validation_wait(struct hia_pool_validation_owner *,
    struct hia_pool_validation_handle, struct hia_pool_validation_event *);
int hia_pool_validation_drop(struct hia_pool_validation_owner *,
    struct hia_pool_validation_handle, struct hia_pool_validation_event *);
int hia_pool_validation_finish(struct hia_pool_validation_owner *,
    struct hia_pool_validation_handle, struct hia_pool_validation_event *);
int hia_pool_validation_check_current(struct hia_pool_validation_owner *,
    struct hia_pool_validation_handle, struct hia_pool_validation_event *);
int hia_pool_validation_freeze(struct hia_pool_validation_owner *, struct hia_pool_validation_event *);
int hia_pool_validation_snapshot(struct hia_pool_validation_owner *, struct hia_pool_validation_event *);
int hia_pool_validation_drain(struct hia_pool_validation_owner *, struct hia_pool_validation_event *);
int hia_pool_validation_wake_descriptor(const struct hia_pool_validation_owner *);
void hia_pool_validation_event_free(struct hia_pool_validation_event *);
#ifdef HIA_POOL_VALIDATION_TEST
struct hia_pool_validation_owner *hia_pool_validation_create_with_threads(hia_pool_image, uint64_t);
int hia_pool_validation_test_finish_generic(struct hia_pool_validation_owner *,
    struct hia_pool_validation_handle, struct hia_pool_validation_event *);
int hia_pool_validation_test_exit_check(void *, const struct hia_pool_validation_call *,
                                       struct hia_pool_validation_error *);
int hia_pool_validation_test_finish_in_thread(struct hia_pool_validation_owner *,
    struct hia_pool_validation_handle, uint64_t *);
#endif
#endif
