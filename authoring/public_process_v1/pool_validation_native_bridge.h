// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_VALIDATION_CARRIER_H
#define HIA_POOL_VALIDATION_CARRIER_H
#include <stdint.h>
/* New raw-thread ABI: shared stop and a nonresetting private serial capability. */
struct pool_validation_native_serial { uint64_t self,magic; _Atomic uint64_t next; uint64_t reserved; };
uint64_t pool_validation_native_serial_init(struct pool_validation_native_serial *);
int pool_validation_native_serial_valid(const struct pool_validation_native_serial *);
#include "pool_profile_native_support.h"
#include <stdatomic.h>
typedef pool_image hia_pool_image;
#include <stdint.h>

struct runtime_pool_validation_native_owner;
struct runtime_pool_validation_native_handle { uint64_t generation, ticket; };
struct runtime_pool_validation_native_call {
    const _Atomic uint64_t *stop;
    uint64_t deadline_low, deadline_high;
    struct runtime_pool_validation_native_handle handle;
};
struct runtime_pool_validation_native_error {
    uint64_t status; /* 0 success, 1 original child error, 2 executor unwind */
    unsigned char *bytes; /* owned by this native transport; allocate with error_copy */
    uint64_t extent;
};
int runtime_pool_validation_native_error_copy(struct runtime_pool_validation_native_error *, uint64_t, const void *, uint64_t);
typedef int (*runtime_pool_validation_native_check)(void *, const struct runtime_pool_validation_native_call *,
                                        struct runtime_pool_validation_native_error *);
struct runtime_pool_validation_native_work {
    void *context;
    runtime_pool_validation_native_check worker_full;
    runtime_pool_validation_native_check owner_full;
    runtime_pool_validation_native_check owner_boundary;
    void (*release_context)(void *);
};
struct runtime_pool_validation_native_event { unsigned char *bytes; uint64_t extent; };

/* Private component ABI. A service-owned profile must supply the actual native
 * verifier callbacks and own their context. This API is not a public profile
 * factory and accepts no caller configuration snapshot. Context ownership moves
 * into submit on success; a mechanical submit failure leaves it with the caller.
 * HIA decides all leases, phases, frozen state and acceptance. The carrier only
 * schedules real blocking work, observes time/stop, and dispatches those effects.
 * An owner is never reset. Destroy is possible only after its real work and all
 * returned tickets have retired; callers must keep the owner alive until then. */
struct runtime_pool_validation_native_owner *runtime_pool_validation_native_create(hia_pool_image, _Atomic uint64_t *, struct pool_validation_native_serial *);
int runtime_pool_validation_native_destroy(struct runtime_pool_validation_native_owner *);
int runtime_pool_validation_native_submit(struct runtime_pool_validation_native_owner *,
    const struct runtime_pool_validation_native_work *, uint64_t, uint64_t,
    struct runtime_pool_validation_native_handle *, struct runtime_pool_validation_native_event *);
int runtime_pool_validation_native_poll(struct runtime_pool_validation_native_owner *,
    struct runtime_pool_validation_native_handle, struct runtime_pool_validation_native_event *);
int runtime_pool_validation_native_wait(struct runtime_pool_validation_native_owner *,
    struct runtime_pool_validation_native_handle, struct runtime_pool_validation_native_event *);
int runtime_pool_validation_native_drop(struct runtime_pool_validation_native_owner *,
    struct runtime_pool_validation_native_handle, struct runtime_pool_validation_native_event *);
int runtime_pool_validation_native_finish(struct runtime_pool_validation_native_owner *,
    struct runtime_pool_validation_native_handle, struct runtime_pool_validation_native_event *);
int runtime_pool_validation_native_check_current(struct runtime_pool_validation_native_owner *,
    struct runtime_pool_validation_native_handle, struct runtime_pool_validation_native_event *);
int runtime_pool_validation_native_freeze(struct runtime_pool_validation_native_owner *, struct runtime_pool_validation_native_event *);
int runtime_pool_validation_native_snapshot(struct runtime_pool_validation_native_owner *, struct runtime_pool_validation_native_event *);
int runtime_pool_validation_native_drain(struct runtime_pool_validation_native_owner *, struct runtime_pool_validation_native_event *);
int runtime_pool_validation_native_wake_descriptor(const struct runtime_pool_validation_native_owner *);
void runtime_pool_validation_native_event_free(struct runtime_pool_validation_native_event *);
#ifdef HIA_POOL_VALIDATION_NATIVE_TEST
struct runtime_pool_validation_native_owner *runtime_pool_validation_native_create_with_threads(hia_pool_image, uint64_t, _Atomic uint64_t *, struct pool_validation_native_serial *);
int runtime_pool_validation_native_test_finish_generic(struct runtime_pool_validation_native_owner *,
    struct runtime_pool_validation_native_handle, struct runtime_pool_validation_native_event *);
int runtime_pool_validation_native_test_exit_check(void *, const struct runtime_pool_validation_native_call *,
                                       struct runtime_pool_validation_native_error *);
int runtime_pool_validation_native_test_finish_in_thread(struct runtime_pool_validation_native_owner *,
    struct runtime_pool_validation_native_handle, uint64_t *);
#endif
#endif
