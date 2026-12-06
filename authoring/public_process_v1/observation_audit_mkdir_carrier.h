// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_OBSERVATION_AUDIT_MKDIR_CARRIER_H
#define HIA_OBSERVATION_AUDIT_MKDIR_CARRIER_H
#include "observation_audit_worker_carrier.h"
#include "statx_availability_carrier.h"
/* The atomic availability cell is process-global and initialized once. It is
 * never supplied/reset by a tool request or a private wire field. This entry
 * executes the original four raw effects plus HIA-selected relaxed loads and
 * stores. HIA owns path traversal, error precedence, and every result byte. */
uint32_t runtime_observation_audit_mkdir(
    hia_observation_audit_image,struct hia_runtime_statx_cell *,
    const void *,uint64_t,void *,uint64_t);
#endif

