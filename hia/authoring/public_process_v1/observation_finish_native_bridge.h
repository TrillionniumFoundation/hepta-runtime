// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_OBSERVATION_FINISH_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_FINISH_NATIVE_BRIDGE_H
#include "observation_preflight_carrier.h"
#include "observation_audit_worker_native_bridge.h"

/* Private Linux AMD64 completion capability. The three entries are the admitted
 * original HIA images. Startup lends its installed configuration capability and
 * retained native audit service; public JSON cannot select either pointer.
 * No libc, TLS, writable static section, or second availability cell is used.
 */
struct hia_observation_finish_native_images {
    hia_preflight_image finish,completion,pretty;
};
struct hia_observation_finish_native_request;
struct hia_observation_finish_native_trace {
    uint64_t sequence,phase,child,code,extent,audit_starts,audit_polls,delivery_only;
};
struct hia_observation_finish_native_request *runtime_observation_finish_new_native(
    const struct hia_observation_finish_native_images *,hia_config_query,
    void *installed_config,struct hia_observation_audit_native_service *);
uint32_t runtime_observation_finish_start_native(
    struct hia_observation_finish_native_request *,uint64_t kind,
    const void *preflight,uint64_t preflight_bytes,const void *value,uint64_t value_bytes);
uint32_t runtime_observation_finish_poll_native(
    struct hia_observation_finish_native_request *,struct hia_preflight_view *);
uint32_t runtime_observation_finish_result_native(
    struct hia_observation_finish_native_request *,void *,uint64_t,uint64_t *);
uint32_t runtime_observation_finish_trace_native(
    struct hia_observation_finish_native_request *,struct hia_observation_finish_native_trace *);
uint32_t runtime_observation_finish_drop_native(struct hia_observation_finish_native_request *);
uint32_t runtime_observation_finish_reset_native(struct hia_observation_finish_native_request *);
uint32_t runtime_observation_finish_free_native(struct hia_observation_finish_native_request *);

/* Start freezes both spans without effects. Poll completes synchronous children
 * in the same invocation; WAIT means an already submitted audit is still owned
 * by the retained service. Drop retires only this caller's handle. Reset/free
 * refuse an active request or unresolved audit ownership. Result borrows bytes
 * through reset/free and a short copy leaves the entire destination unchanged.
 * Calls on one request use the original nonblocking acquire/release busy flag.
 * The owner must exclude concurrent free, as at the original private boundary.
 * Ordinary Linux AMD64 pages are 4096 bytes; every grow allocation retains both
 * PROT_NONE guard pages and the original logical (unrounded) capacity.
 */
#endif
