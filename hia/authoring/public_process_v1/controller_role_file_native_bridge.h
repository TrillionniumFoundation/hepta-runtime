// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_CONTROLLER_ROLE_FILE_NATIVE_BRIDGE_H
#define HIA_CONTROLLER_ROLE_FILE_NATIVE_BRIDGE_H
#include "statx_metadata_native_bridge.h"
/* Same twelve fixed effects; only File::metadata uses its shared HIA owner.
 * The effect never closes a descriptor on behalf of the metadata child. */
uint32_t runtime_controller_role_file_effect_text(void *,uint64_t,const char *,
    hia_runtime_byte_image,hia_runtime_byte_image,struct hia_runtime_statx_native_anchor *);
#endif
