// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_RECORD_IO_NATIVE_BRIDGE_H
#define HIA_RECORD_IO_NATIVE_BRIDGE_H
#include <stdint.h>
#include "statx_metadata_native_bridge.h"

/* Private synchronous transport for the original HIA record reader. The
 * metadata image and process anchor are fixed installed capabilities, never
 * public JSON values. The anchor is borrowed and is neither initialized nor
 * reset here. All input/output/work spans retain the original HIA contract.
 * The record pump alone owns any FD it opens; metadata only borrows that FD.
 * Full uint64 HIA results are preserved. A child RESOURCE retires the owned
 * FD before returning RESOURCE; malformed child frames return INVALID.
 */
uint64_t runtime_process_record_io_native(hia_runtime_byte_image record_image,
    hia_runtime_byte_image metadata_image,
    struct hia_runtime_statx_native_anchor *shared_anchor,
    const void *input,uint64_t input_bytes,void *output,uint64_t output_capacity,
    void *workspace,uint64_t workspace_capacity);
#endif
