// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_OBSERVATION_DIRECT_CARRIER_H
#define HIA_OBSERVATION_DIRECT_CARRIER_H
#include "observation_preflight_carrier.h"
struct hia_release_images { hia_preflight_image project,capture,sha256,error; };
struct hia_release_cache;
struct hia_prepare_images {
    hia_preflight_image prepare,admission,wire;
    struct hia_release_images release;
};
struct hia_observation_direct_images {
    hia_preflight_image direct;
    struct hia_preflight_images preflight;
    struct hia_prepare_images prepare;
    hia_preflight_image transport,value,diagnostic;
};
struct hia_observation_direct_trace {
    uint64_t sequence,phase,child,code,extent,delivery_only;
    uint64_t capture_polls,submissions,deadline_low,deadline_high,clock_seconds,clock_nanos;
};
struct hia_observation_direct_request;
/* All capabilities come from the same installed controller. The environment
 * is the immutable original controller environment; tool parameters cannot
 * provide it. The independent direct actor is already started and remains
 * owned by controller startup/shutdown, never by an individual request. */
struct hia_observation_direct_request *runtime_observation_direct_new(
    const struct hia_observation_direct_images *,hia_config_query,void *installed_config,
    struct hia_release_cache *,void *original_direct_actor,const char *const *environment);
uint32_t runtime_observation_direct_start(struct hia_observation_direct_request *,
    uint64_t kind,const void *parameters,uint64_t bytes);
uint32_t runtime_observation_direct_poll(struct hia_observation_direct_request *,
    struct hia_preflight_view *);
uint32_t runtime_observation_direct_result(struct hia_observation_direct_request *,
    void *,uint64_t,uint64_t *);
uint32_t runtime_observation_direct_trace(struct hia_observation_direct_request *,
    struct hia_observation_direct_trace *);
/* Only actual caller-future destruction releases this actor request. The actor
 * retains its original child and cleanup until actual reap. No global freeze,
 * replacement spawn, per-request join worker, or PID-based ownership is used. */
uint32_t runtime_observation_direct_drop(struct hia_observation_direct_request *);
uint32_t runtime_observation_direct_reset(struct hia_observation_direct_request *);
uint32_t runtime_observation_direct_free(struct hia_observation_direct_request *);
#endif
