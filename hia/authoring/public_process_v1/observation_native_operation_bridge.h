// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_OBSERVATION_NATIVE_OPERATION_BRIDGE_H
#define HIA_OBSERVATION_NATIVE_OPERATION_BRIDGE_H
#include "observation_prepare_native_bridge.h"
struct hia_observation_operation_images {
    hia_runtime_byte_image operation,materialize,command,result,value,error;
    struct hia_prepare_text_images preparation;
};
struct hia_observation_operation_view { const void *bytes;uint64_t extent,code; };
struct hia_observation_operation_trace { uint64_t sequence,phase,child,code,extent,redeliveries; };
struct hia_observation_operation;

/* Both capabilities are borrowed from actual process startup. Public request
 * bytes cannot manufacture the installed cache, its sealed image loan or hub.
 * All borrowed images/capabilities remain alive until every request is freed.
 * This owner covers one default direct native read/status snapshot, not pool
 * admission or the higher status lifecycle. The original operation HIA creates
 * one u128 absolute deadline before preparation; this bridge never resets it.
 */
struct hia_observation_operation *runtime_observation_native_operation_new_native(
    const struct hia_observation_operation_images *,struct hia_release_text_cache *,void *shared_read_hub);
uint32_t runtime_observation_native_operation_start_native(struct hia_observation_operation *,const void *,uint64_t);
uint32_t runtime_observation_native_operation_poll_native(struct hia_observation_operation *,struct hia_observation_operation_view *);
uint32_t runtime_observation_native_operation_result_native(struct hia_observation_operation *,void *,uint64_t,uint64_t *);
uint32_t runtime_observation_native_operation_trace_native(struct hia_observation_operation *,struct hia_observation_operation_trace *);
uint32_t runtime_observation_native_operation_drop_native(struct hia_observation_operation *);
uint32_t runtime_observation_native_operation_reset_native(struct hia_observation_operation *);
uint32_t runtime_observation_native_operation_free_native(struct hia_observation_operation *);

/* No await/yield between clock/prepare/materialize/submit. WAIT is returned
 * only for the same real actor future. Drop releases this caller; the original
 * actor retains in-flight process/reap responsibility. It is not a join.
 * Borrowed result bytes end before reset/free. Completed delivery growth copies
 * retained bytes and cannot submit, prepare or sample the clock a second time.
 */
uint64_t runtime_observation_monotonic_native(const void *,uint64_t,void *,uint64_t);
#endif
