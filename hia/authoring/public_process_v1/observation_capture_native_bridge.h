// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_OBSERVATION_CAPTURE_NATIVE_BRIDGE_H
#define HIA_OBSERVATION_CAPTURE_NATIVE_BRIDGE_H
#include "statx_metadata_native_bridge.h"
/* A synchronous private effect. All capabilities remain borrowed; no descriptor
 * is closed and no availability cell is created, initialized or reset here. */
uint32_t runtime_observation_capture_effect_text(void *workspace,uint64_t capacity,
    int64_t descriptor,hia_runtime_byte_image sha256,hia_runtime_byte_image error,
    hia_runtime_byte_image metadata,struct hia_runtime_statx_native_anchor *);
#endif
