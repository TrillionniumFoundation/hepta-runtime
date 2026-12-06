// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_OBSERVATION_BODY_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_BODY_NATIVE_BRIDGE_H
#include "observation_preflight_native_bridge.h"
#include "observation_finish_native_bridge.h"

/* Private startup binding, never a public input. The actual execution owner
 * contains route selection and the complete status lifecycle in HIA.  These
 * four mechanical callbacks share that one exclusively borrowed request. */
struct hia_observation_execution_binding {
    void *request;
    uint32_t (*start)(void *,const void *,uint64_t);
    uint32_t (*poll)(void *,struct hia_preflight_view *);
    uint32_t (*drop)(void *);
    uint32_t (*reset)(void *);
};
struct hia_observation_body_native_request;

/* pool_requested points at the real process owner's 8-byte-aligned 0/1 cell,
 * with acquire semantics; it is never inferred from a host JSON snapshot.
 * Startup owns every image/capability until all body requests retire.  Child
 * requests are not concurrently usable by another body. This constructor
 * copies the private execution binding, but borrows the actual owner. */
struct hia_observation_body_native_request *runtime_observation_body_new_native(
    hia_preflight_image body,const uint64_t *pool_requested,
    struct hia_preflight_native_request *,
    const struct hia_observation_execution_binding *,
    struct hia_observation_finish_native_request *);
uint32_t runtime_observation_body_start_native(struct hia_observation_body_native_request *,const void *,uint64_t);
uint32_t runtime_observation_body_poll_native(struct hia_observation_body_native_request *,struct hia_preflight_view *);
uint32_t runtime_observation_body_result_native(struct hia_observation_body_native_request *,void *,uint64_t,uint64_t *);
uint32_t runtime_observation_body_trace_native(struct hia_observation_body_native_request *,struct hia_preflight_trace *);
uint32_t runtime_observation_body_drop_native(struct hia_observation_body_native_request *);
uint32_t runtime_observation_body_reset_native(struct hia_observation_body_native_request *);
uint32_t runtime_observation_body_free_native(struct hia_observation_body_native_request *);

/* Start copies input without effects. Poll runs preflight synchronously, then
 * yields only for the same started execution or audit request. Cancellation
 * drops that caller and retains the child's actual cleanup owner. Failed
 * child release is retained for retry. Result copy SHORT writes no prefix;
 * borrowed output expires at reset/free. Reset refuses an active request. */
#endif
