// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_OBSERVATION_LEGACY_STATUS_OPERATION_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_LEGACY_STATUS_OPERATION_NATIVE_BRIDGE_H
#include "borrowed_bytes_carrier.h"

struct hia_legacy_status_operation_images {
    hia_runtime_byte_image owner,wire,materialize,command,result,value,error,materialize_tail;
};
struct hia_legacy_status_operation_view { const void *bytes; uint64_t extent,code; };
struct hia_legacy_status_operation_trace { uint64_t sequence,phase,child,code,extent,redeliveries; };
struct hia_legacy_status_operation;

/* Both the actual image tuple and the process's original read hub are private
 * startup capabilities and remain alive until every request is freed. Input
 * bytes are PJLSOQ01 (56 bytes) followed by complete bound PJOGR001 status.
 * The private controller supplies wait at +40 and facts at +48; public JSON
 * cannot provide these fields. Only direct system/Python plans are admitted.
 * This operation is one observation; the outer status owner retains polling.
 * HIA retains the original one-shot deadline and owns all commands, JSON and
 * diagnostic bytes. The bridge never accepts a public program, fd or pointer.
 */
struct hia_legacy_status_operation *runtime_observation_legacy_status_operation_new_native(
    const struct hia_legacy_status_operation_images *,void *same_actual_read_hub);
uint32_t runtime_observation_legacy_status_operation_start_native(struct hia_legacy_status_operation *,const void *,uint64_t);
uint32_t runtime_observation_legacy_status_operation_poll_native(struct hia_legacy_status_operation *,struct hia_legacy_status_operation_view *);
uint32_t runtime_observation_legacy_status_operation_result_native(struct hia_legacy_status_operation *,void *,uint64_t,uint64_t *);
uint32_t runtime_observation_legacy_status_operation_trace_native(struct hia_legacy_status_operation *,struct hia_legacy_status_operation_trace *);
uint32_t runtime_observation_legacy_status_operation_drop_native(struct hia_legacy_status_operation *);
uint32_t runtime_observation_legacy_status_operation_reset_native(struct hia_legacy_status_operation *);
uint32_t runtime_observation_legacy_status_operation_free_native(struct hia_legacy_status_operation *);

/* Clock, wire, environment borrowing and actor submission occur in one poll.
 * Only the same actual direct actor future yields WAIT. Completed child and
 * result bytes remain retained across output growth. Borrowed views expire at
 * reset/free; drop relinquishes this caller and is not an actor join.
 * System Instant-add overflow / original clock panic is a private FAULT;
 * Python checked-add overflow is the original runtime error result.
 */
#endif
