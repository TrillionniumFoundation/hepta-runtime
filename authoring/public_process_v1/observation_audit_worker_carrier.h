// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_OBSERVATION_AUDIT_WORKER_CARRIER_H
#define HIA_OBSERVATION_AUDIT_WORKER_CARRIER_H
#include "borrowed_bytes_carrier.h"
typedef hia_runtime_byte_image hia_observation_audit_image;
struct hia_observation_audit_service;
struct hia_observation_audit_request;
struct hia_runtime_statx_cell;
struct hia_observation_audit_images {
    hia_observation_audit_image worker,prepare,mkdir,metadata;
};
struct hia_observation_audit_trace {
    uint64_t identity,worker_tid,phase,worker_active,caller_attached;
    uint64_t append_calls,resumes,last_token,recorded;
};
/* Controller-private capabilities. The installed append owner is the one
 * original shared pump, including its unchanged warm-readiness state and lock.
 * Startup binds the metadata image and the same process-lifetime atomic cell
 * to the idle append owner before publishing this service. A non-idle owner
 * or a different existing binding is refused without replacing its state.
 * Neither image nor owner is accepted through public tool parameters. */
struct hia_observation_audit_service *runtime_observation_audit_service_new(
    const struct hia_observation_audit_images *,void *installed_append_owner,
    struct hia_runtime_statx_cell *installed_process_statx_cell);
/* Free only after all real requests and detached workers have retired. This
 * does not cancel, destroy, or replace the borrowed installed append owner. */
int runtime_observation_audit_service_free(struct hia_observation_audit_service *);
uint64_t runtime_observation_audit_service_retained(struct hia_observation_audit_service *);
/* Freeze a full HPOAQ001 frame before publishing the actual blocking worker.
 * NULL means no worker was launched. A spawn failure has a settled false
 * verdict on the returned request, preserving the observation result. */
struct hia_observation_audit_request *runtime_observation_audit_start(
    struct hia_observation_audit_service *,const void *frozen,uint64_t bytes);
/* WAIT or 0. Only on 0 is recorded written with the settled HIA verdict.
 * Repeated completed polls deliver the same verdict; they never re-append. */
uint32_t runtime_observation_audit_poll(struct hia_observation_audit_request *,uint64_t *recorded);
uint32_t runtime_observation_audit_trace(
    struct hia_observation_audit_request *,struct hia_observation_audit_trace *);
/* Exactly one caller owns this handle. Drop consumes it and detaches delivery;
 * a live worker retains all frozen bytes and same-thread pump continuation. */
uint32_t runtime_observation_audit_drop(struct hia_observation_audit_request *);
#endif

