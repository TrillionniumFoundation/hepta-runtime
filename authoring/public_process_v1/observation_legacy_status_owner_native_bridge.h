/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_OBSERVATION_LEGACY_STATUS_OWNER_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_LEGACY_STATUS_OWNER_NATIVE_BRIDGE_H
#include <stdint.h>

/* Private Linux x86-64 borrowed-bytes images, never public JSON pointers. */
typedef uint64_t (*hia_legacy_status_owner_image)(const void *,uint64_t,void *,uint64_t,void *,uint64_t);
struct hia_legacy_status_owner_images {
    hia_legacy_status_owner_image owner,schedule,terminal,lifecycle,value,diagnostic,errno_display;
};
struct hia_legacy_status_owner_view {
    const unsigned char *bytes;
    uint64_t extent,code;
};
struct hia_legacy_status_owner_trace {
    uint64_t sequence,phase,child,code,extent,redeliveries;
};

/* The installed cell, legacy_helpers capability, registry and images outlive this
 * owner. legacy_status_operation is an exclusive per-request borrow in idle state:
 * no other request may start/poll/reset it until this owner is freed. Normal
 * successful snapshots are copied then reset; no cache or registry is reset.
 *
 * Public input is the complete PJOOQ001/PJOGR001 status frame, kind=2,
 * pool=0 and wait=0. Only the public factory supplies this typed frame.
 * Private PJLSQ001 + wait/key_bytes/template_bytes/0/0 (48 bytes), then
 * key and that same PJOOQ001 template, additionally exercises original
 * internal waits. Its key must equal record.idempotency_key (or empty).
 * HIA owns flags, pre-acquisition order, window, elapsed age and 100 ms
 * retry policy; only the private helper capability selects installed/env
 * roles. The process envp must be the one admitted by original startup.
 *
 * start copies the complete input. poll drives synchronous work in one poll;
 * WAIT (0xffffffdf) means an actual helper/observation/timer remains pending.
 * Result uses PJOOR001, logical return 32, full extent 32+payload. All HIA
 * returns are validated as full u64 before the public uint32 carrier status.
 * A SHORT copy preserves the original completed result.
 *
 * drop releases caller references and requests cancellation through existing
 * owners. Their independent workers retain cleanup; drop does not join.
 * reset refuses an active request. free never frees any borrowed capability. */
void *runtime_observation_legacy_status_owner_new_native(const struct hia_legacy_status_owner_images *,
    void *legacy_helpers,void *helper_registry,void *legacy_status_operation,void **installed_cell);
uint32_t runtime_observation_legacy_status_owner_start_native(void *,const void *,uint64_t);
uint32_t runtime_observation_legacy_status_owner_poll_native(void *,struct hia_legacy_status_owner_view *);
uint32_t runtime_observation_legacy_status_owner_result_native(void *,void *,uint64_t,uint64_t *);
uint32_t runtime_observation_legacy_status_owner_trace_native(void *,struct hia_legacy_status_owner_trace *);
uint32_t runtime_observation_legacy_status_owner_drop_native(void *);
uint32_t runtime_observation_legacy_status_owner_reset_native(void *);
uint32_t runtime_observation_legacy_status_owner_free_native(void *);
uint32_t runtime_observation_legacy_status_clock_native(const void *,uint64_t,void *,uint64_t);
#endif
