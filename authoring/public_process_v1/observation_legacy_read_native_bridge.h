// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_OBSERVATION_LEGACY_READ_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_LEGACY_READ_NATIVE_BRIDGE_H
#include "borrowed_bytes_carrier.h"

struct hia_legacy_read_images {
    hia_runtime_byte_image owner,wire,materialize,command,result,value,error;
};
struct hia_legacy_read_view { const void *bytes; uint64_t extent,code; };
struct hia_legacy_read_trace { uint64_t sequence,phase,child,code,extent,redeliveries; };
struct hia_legacy_read;

/* Both the actual image tuple and the process's original read hub are private
 * startup capabilities and remain alive until every request is freed. Input
 * bytes are the complete bound PJOOQ001/PJOGR001 read frame, limited to direct
 * system and direct Python plans. This is not a pool or status implementation.
 * HIA retains the original one-shot deadline and owns all commands, JSON and
 * diagnostic bytes. The bridge never accepts a public program, fd or pointer.
 */
struct hia_legacy_read *runtime_observation_legacy_read_new_native(
    const struct hia_legacy_read_images *,void *same_actual_read_hub);
uint32_t runtime_observation_legacy_read_start_native(struct hia_legacy_read *,const void *,uint64_t);
uint32_t runtime_observation_legacy_read_poll_native(struct hia_legacy_read *,struct hia_legacy_read_view *);
uint32_t runtime_observation_legacy_read_result_native(struct hia_legacy_read *,void *,uint64_t,uint64_t *);
uint32_t runtime_observation_legacy_read_trace_native(struct hia_legacy_read *,struct hia_legacy_read_trace *);
uint32_t runtime_observation_legacy_read_drop_native(struct hia_legacy_read *);
uint32_t runtime_observation_legacy_read_reset_native(struct hia_legacy_read *);
uint32_t runtime_observation_legacy_read_free_native(struct hia_legacy_read *);

/* Clock, wire, environment borrowing and actor submission occur in one poll.
 * Only the same actual direct actor future yields WAIT. Completed child and
 * result bytes remain retained across output growth. Borrowed views expire at
 * reset/free; drop relinquishes this caller and is not an actor join.
 * System Instant-add overflow / original clock panic is a private FAULT;
 * Python checked-add overflow is the original runtime error result.
 */
#endif
