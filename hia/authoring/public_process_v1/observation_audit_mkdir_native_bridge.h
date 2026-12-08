// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_OBSERVATION_AUDIT_MKDIR_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_AUDIT_MKDIR_NATIVE_BRIDGE_H
#include "statx_metadata_native_bridge.h"

/* New private native carrier. HIA owns the complete mkdir and metadata policy.
 * Startup supplies its one process anchor. This function never creates or
 * resets an availability cell and never closes borrowed descriptors.
 * The input is copied before the first HIA call. An error or short capacity
 * leaves output untouched; only an admitted complete 32-byte result is copied.
 */
uint32_t runtime_observation_audit_mkdir_native(hia_runtime_byte_image,
    struct hia_runtime_statx_native_anchor *,const void *,uint64_t,void *,uint64_t);
#endif
