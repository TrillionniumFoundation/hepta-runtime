/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_OBSERVATION_STATUS_OWNER_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_STATUS_OWNER_NATIVE_BRIDGE_H
#include <stdint.h>

/* Private Linux x86-64 borrowed-bytes images, never public JSON pointers. */
typedef uint64_t (*hia_status_owner_image)(const void *,uint64_t,void *,uint64_t,void *,uint64_t);
struct hia_status_owner_images {
    hia_status_owner_image owner,schedule,terminal,lifecycle,value,diagnostic,errno_display;
};
struct hia_status_owner_view {
    const unsigned char *bytes;
    uint64_t extent,code;
};
struct hia_status_owner_trace {
    uint64_t sequence,phase,child,code,extent,redeliveries;
};

/* The installed cell, status5 capability, registry and images outlive this
 * owner. native_operation is an exclusive per-request borrow in idle state:
 * no other request may start/poll/reset it until this owner is freed. Normal
 * successful snapshots are copied then reset; no cache or registry is reset.
 *
 * Input: PJSTQ001 + wait/key_bytes/operation_bytes/0/0 (48 bytes), then key
 * and one exact PJONOQ01 status template. HIA owns the final HIAJOBQ1 flags,
 * original pre-acquisition order, window, elapsed age and 100 ms retry policy.
 * The actual immutable published cell supplies raw/lifecycle selections.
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
void *runtime_observation_status_owner_new_native(const struct hia_status_owner_images *,
    void *status5,void *helper_registry,void *native_operation,void **installed_cell);
uint32_t runtime_observation_status_owner_start_native(void *,const void *,uint64_t);
uint32_t runtime_observation_status_owner_poll_native(void *,struct hia_status_owner_view *);
uint32_t runtime_observation_status_owner_result_native(void *,void *,uint64_t,uint64_t *);
uint32_t runtime_observation_status_owner_trace_native(void *,struct hia_status_owner_trace *);
uint32_t runtime_observation_status_owner_drop_native(void *);
uint32_t runtime_observation_status_owner_reset_native(void *);
uint32_t runtime_observation_status_owner_free_native(void *);
uint32_t runtime_observation_status_clock_native(const void *,uint64_t,void *,uint64_t);
#endif
