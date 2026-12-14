// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_OBSERVATION_PREFLIGHT_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_PREFLIGHT_NATIVE_BRIDGE_H
#include "observation_preflight_carrier.h"
#include "statx_metadata_native_bridge.h"

/* New private native capability. The directory image uses the shared-anchor
 * mkdir wire; metadata is the admitted complete FileAttr owner. These are
 * distinct from the old serial-cache directory/metadata carrier contract. */
struct hia_preflight_native_images {
    hia_preflight_image preflight,value,params,binding,directory,mkdir,error;
    hia_preflight_image record_io,record,profile,metadata;
};
struct hia_preflight_native_request;

/* Startup owns installed_owner and its serialization domain, all image spans,
 * and the single process statx anchor until every request has been retired.
 * Public request bytes cannot manufacture any of these capabilities. */
struct hia_preflight_native_request *runtime_observation_preflight_new_native(
    const struct hia_preflight_native_images *,hia_config_query,void *installed_owner,
    struct hia_runtime_statx_native_anchor *);
uint32_t runtime_observation_preflight_start_native(struct hia_preflight_native_request *,const void *,uint64_t);
uint32_t runtime_observation_preflight_poll_native(struct hia_preflight_native_request *,struct hia_preflight_view *);
uint32_t runtime_observation_preflight_result_native(struct hia_preflight_native_request *,void *,uint64_t,uint64_t *);
uint32_t runtime_observation_preflight_trace_native(struct hia_preflight_native_request *,struct hia_preflight_trace *);
uint32_t runtime_observation_preflight_drop_native(struct hia_preflight_native_request *);
uint32_t runtime_observation_preflight_reset_native(struct hia_preflight_native_request *);
uint32_t runtime_observation_preflight_free_native(struct hia_preflight_native_request *);
#endif
