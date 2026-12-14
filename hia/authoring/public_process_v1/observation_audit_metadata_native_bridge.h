/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_OBSERVATION_AUDIT_METADATA_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_AUDIT_METADATA_NATIVE_BRIDGE_H
#include <stdint.h>
#include "statx_metadata_native_bridge.h"
/* Startup-only private binding. Both children borrow the same process anchor;
 * caller JSON cannot choose it. The append owner retains its original lock,
 * descriptor and destruction responsibilities. No ownership is transferred. */
int64_t jobs_audit_bind_observation_metadata_native(
    void *append_owner, hia_runtime_byte_image metadata_image,
    struct hia_runtime_statx_native_anchor *process_anchor);
#endif
