// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_OBSERVATION_FINISH_CARRIER_H
#define HIA_OBSERVATION_FINISH_CARRIER_H
#include "observation_preflight_carrier.h"
#include "observation_audit_worker_carrier.h"
struct hia_observation_finish_images { hia_preflight_image finish,completion,pretty; };
struct hia_observation_finish_request;
struct hia_observation_finish_trace {
    uint64_t sequence,phase,child,code,extent,audit_starts,audit_polls,delivery_only;
};
/* The dispatcher borrows its real installed configuration and retained append
 * service. A public tool parameter cannot supply either capability. */
struct hia_observation_finish_request *runtime_observation_finish_new(
    const struct hia_observation_finish_images *,hia_config_query,void *installed_config,
    struct hia_observation_audit_service *installed_audit);
/* Only the dispatcher's successful preflight and canonical remote Value reach
 * this private boundary. Start freezes both byte spans and performs no effect. */
uint32_t runtime_observation_finish_start(struct hia_observation_finish_request *,
    uint64_t kind,const void *preflight,uint64_t preflight_bytes,const void *value,uint64_t value_bytes);
/* Poll runs all synchronous preparation before it can return WAIT. WAIT means
 * the actual retained audit worker is pending, never a pure child boundary. */
uint32_t runtime_observation_finish_poll(struct hia_observation_finish_request *,struct hia_preflight_view *);
uint32_t runtime_observation_finish_result(struct hia_observation_finish_request *,void *,uint64_t,uint64_t *);
uint32_t runtime_observation_finish_trace(struct hia_observation_finish_request *,struct hia_observation_finish_trace *);
/* Drop detaches delivery from an already-started worker. It never cancels that
 * worker, resets its append lease or recomputes its event. */
uint32_t runtime_observation_finish_drop(struct hia_observation_finish_request *);
uint32_t runtime_observation_finish_reset(struct hia_observation_finish_request *);
uint32_t runtime_observation_finish_free(struct hia_observation_finish_request *);
#endif
