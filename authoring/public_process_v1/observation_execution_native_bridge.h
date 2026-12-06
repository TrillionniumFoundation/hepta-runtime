/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_OBSERVATION_EXECUTION_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_EXECUTION_NATIVE_BRIDGE_H
#include <stdint.h>
#include "observation_preflight_carrier.h"
struct hia_observation_execution_request;
/* Constructed by the installed process owner. Every nonempty entry is an
 * exclusive request borrow and has all five members. An all-zero entry is a
 * missing private capability; selecting it is an ABI rejection, never a
 * transport fallback. This interface alone does not qualify a public graph.
 * Ordinals: native read/status, pool read/status, system read/status, Python
 * read/status. All child views use logical PJOOR001 return 32 and full extent.
 * Empty/error and WAIT views contain three zero words except settled errors'
 * final code. A child result remains borrowed until successful reset. */
struct hia_observation_execution_child_binding {
    void *request;
    uint32_t (*start)(void *,const void *,uint64_t);
    uint32_t (*poll)(void *,struct hia_preflight_view *);
    uint32_t (*drop)(void *);
    uint32_t (*reset)(void *);
};
struct hia_observation_execution_request *runtime_observation_execution_new_native(
    void *execution_image,const struct hia_observation_execution_child_binding bindings[8]);
uint32_t runtime_observation_execution_start_native(
    struct hia_observation_execution_request *,const void *,uint64_t);
uint32_t runtime_observation_execution_poll_native(
    struct hia_observation_execution_request *,struct hia_preflight_view *);
uint32_t runtime_observation_execution_result_native(
    struct hia_observation_execution_request *,void *,uint64_t,uint64_t *);
uint32_t runtime_observation_execution_trace_native(
    struct hia_observation_execution_request *,struct hia_preflight_trace *);
uint32_t runtime_observation_execution_drop_native(struct hia_observation_execution_request *);
uint32_t runtime_observation_execution_reset_native(struct hia_observation_execution_request *);
uint32_t runtime_observation_execution_free_native(struct hia_observation_execution_request *);
/* Reset/free never free borrowed child requests. After drop or reset failure,
 * the selected child stays owned by this continuation until a successful
 * retry. No operation deadline is sampled or reset by this mechanical owner. */
#endif
