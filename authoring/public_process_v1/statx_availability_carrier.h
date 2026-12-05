// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_STATX_AVAILABILITY_CARRIER_H
#define HIA_STATX_AVAILABILITY_CARRIER_H
#include <stdint.h>
struct hia_runtime_statx_cell;
/* One process-lifetime cell, initialized to Unknown exactly once. Controller
 * startup borrows this capability for every HIA metadata owner; no public
 * argument selects, creates, resets, or serializes it. */
struct hia_runtime_statx_cell *hia_runtime_statx_global(void);
/* Raw atomic primitives only. The consuming HIA owner decides when to load,
 * which comparison applies, and whether/what to store. There is no cache reset. */
int hia_runtime_statx_load(struct hia_runtime_statx_cell *,uint64_t *);
int hia_runtime_statx_store(struct hia_runtime_statx_cell *,uint64_t);
#endif

