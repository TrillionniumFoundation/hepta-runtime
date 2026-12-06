/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_HELPER_PROCESS_NATIVE_BRIDGE_H
#define HIA_HELPER_PROCESS_NATIVE_BRIDGE_H
#include "helper_process_carrier.h"

/* Separate native capabilities. All process decisions remain in the admitted
 * owner/registry/shutdown/diagnostic HIA images. The carrier owns only actual
 * kernel objects and byte storage. It has no libc, TLS, or writable static data.
 * Caller drop requests cancellation; its worker retains the original child and
 * registry reference until the HIA owner confirms the original cleanup. */
struct hia_helper_native_registry;
struct hia_helper_native_request;
struct hia_helper_native_registry *runtime_helper_registry_new_native(const struct hia_helper_images *);
uint32_t runtime_helper_registry_free_native(struct hia_helper_native_registry *);
uint32_t runtime_helper_snapshot_native(struct hia_helper_native_registry *,struct hia_helper_snapshot *);
uint32_t runtime_helper_freeze_native(struct hia_helper_native_registry *);
uint32_t runtime_helper_start_native(struct hia_helper_native_registry *,int,const void *,uint64_t,
    const struct hia_helper_limits *,struct hia_helper_native_request **,struct hia_helper_view *);
uint32_t runtime_helper_poll_native(struct hia_helper_native_request *,struct hia_helper_view *);
uint32_t runtime_helper_result_native(struct hia_helper_native_request *,void *,uint64_t,uint64_t *);
uint32_t runtime_helper_cancel_native(struct hia_helper_native_request *);
uint32_t runtime_helper_drop_native(struct hia_helper_native_request *);
uint32_t runtime_helper_shutdown_native(struct hia_helper_native_registry *,void *,uint64_t,uint64_t *);
#ifdef HIA_HELPER_OBSERVED
uint32_t runtime_helper_observe_native(struct hia_helper_native_registry *,hia_helper_observer,void *);
#endif
#endif
