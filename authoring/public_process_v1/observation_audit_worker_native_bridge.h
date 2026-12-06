// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_OBSERVATION_AUDIT_WORKER_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_AUDIT_WORKER_NATIVE_BRIDGE_H
#include <stdint.h>
#include "statx_metadata_native_bridge.h"

/* Distinct native capability ABI. Every image is the fully admitted original
 * HIA owner. Startup binds its one process anchor and actual append capability
 * before publishing this service; public arguments select neither capability.
 * All child execution is HIA plus raw-syscall text, with no libc or TLS calls.
 */
struct hia_observation_audit_native_images {
    hia_runtime_byte_image worker,prepare,mkdir,metadata;
};
struct hia_observation_audit_native_service;
struct hia_observation_audit_native_request;
struct hia_observation_audit_native_trace {
    uint64_t identity,worker_tid,phase,worker_active,caller_attached;
    uint64_t append_calls,resumes,last_token,recorded;
};
struct hia_observation_audit_native_service *
runtime_observation_audit_service_new_native(
    const struct hia_observation_audit_native_images *,void *append,
    struct hia_runtime_statx_native_anchor *);
int runtime_observation_audit_service_free_native(struct hia_observation_audit_native_service *);
uint64_t runtime_observation_audit_service_retained_native(struct hia_observation_audit_native_service *);
struct hia_observation_audit_native_request *runtime_observation_audit_start_native(
    struct hia_observation_audit_native_service *,const void *frozen,uint64_t bytes);
uint32_t runtime_observation_audit_poll_native(
    struct hia_observation_audit_native_request *,uint64_t *recorded);
uint32_t runtime_observation_audit_trace_native(
    struct hia_observation_audit_native_request *,struct hia_observation_audit_native_trace *);
uint32_t runtime_observation_audit_drop_native(struct hia_observation_audit_native_request *);

/* A successful start freezes the complete input before returning its caller
 * handle. Drop detaches delivery only; HIA still drives the same real worker
 * through preparation, invoke/resume and release. A retained-count zero means
 * owned audit/request resources were retired, not a pthread join guarantee.
 * Each raw Linux thread exclusively frees its own guarded stack after its last
 * request access and then exits. The service and text stay alive until all
 * callers and retained operations have finished. Internal ABI faults preserve
 * unresolved capability ownership and refuse successful service retirement.
 */
#endif
