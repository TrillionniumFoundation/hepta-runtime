// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_OBSERVATION_PREFLIGHT_CARRIER_H
#define HIA_OBSERVATION_PREFLIGHT_CARRIER_H
#include <stdint.h>

typedef uint64_t (*hia_preflight_image)(const void *,uint64_t,void *,uint64_t,void *,uint64_t);
/* A process-owned installed configuration capability. Its complete response
 * stays borrowed until the next query or owner retirement; the carrier copies
 * it in the same serialized invocation before yielding. Only immutable original op 6/op 16 can reach this callback.
 * The dispatcher retains this owner and its ordinary serialization domain
 * until every borrowing preflight request is retired. */
typedef uint32_t (*hia_config_query)(void *,const void *,uint64_t,const void **,uint64_t *);
struct hia_preflight_images {
    hia_preflight_image preflight,value,params,binding,directory,mkdir,error,record_io,record,profile;
};
struct hia_preflight_view { const void *bytes; uint64_t count,code; };
struct hia_preflight_trace { uint64_t sequence,phase,child,code,extent,delivery_only; };
struct hia_preflight_request;

struct hia_preflight_request *runtime_observation_preflight_new(
    const struct hia_preflight_images *,hia_config_query,void *installed_owner);
/* start owns an immutable copy; no child or filesystem effect runs yet. */
uint32_t runtime_observation_preflight_start(struct hia_preflight_request *,const void *,uint64_t);
/* 0xffffffdf retains the future. Otherwise the view borrows the same request
 * through result delivery/reset. Each poll invokes at most one child; pure
 * buffer growth and delivery of completed bytes do not invoke it again. */
uint32_t runtime_observation_preflight_poll(struct hia_preflight_request *,struct hia_preflight_view *);
/* A short output returns 0xfffffffe without writing any output prefix.
 * The completed response remains owned; retry does not repeat a child. */
uint32_t runtime_observation_preflight_result(struct hia_preflight_request *,void *,uint64_t,uint64_t *);
uint32_t runtime_observation_preflight_trace(struct hia_preflight_request *,struct hia_preflight_trace *);
/* Drop means actual future destruction, independently of MCP cancellation
 * notification. It cannot affect another request or the installed owner. */
uint32_t runtime_observation_preflight_drop(struct hia_preflight_request *);
/* Active futures must complete or be explicitly dropped before reset/free. */
uint32_t runtime_observation_preflight_reset(struct hia_preflight_request *);
uint32_t runtime_observation_preflight_free(struct hia_preflight_request *);
#endif
