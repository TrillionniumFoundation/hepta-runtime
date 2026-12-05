// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_STATX_METADATA_CARRIER_H
#define HIA_STATX_METADATA_CARRIER_H
#include "borrowed_bytes_carrier.h"
#include "statx_availability_carrier.h"
/* Controller-private capability and borrowed descriptor/path. mode is fixed
 * by the owning HIA operation: 0 File::metadata, 1 follow, 2 nofollow. A path
 * operation may use the actual owned dirfd or AT_FDCWD. This never owns/closes
 * that descriptor and never receives an availability snapshot from a caller.
 * Result is the full HIA-owned 224B PJRSMR01 record: kind/error/has_statx,
 * zero-initialized GNU x86_64 stat64[144], mask/btime seconds/nanoseconds.
 */
uint32_t runtime_statx_metadata(hia_runtime_byte_image,
    struct hia_runtime_statx_cell *,uint64_t mode,int descriptor,
    const void *path,uint64_t path_bytes,void *output,uint64_t output_capacity);
#endif
