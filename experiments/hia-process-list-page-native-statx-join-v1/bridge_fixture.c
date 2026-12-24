// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
// Private fixture exports only, unchanged actual native bridge performs all effects.
#include "statx_metadata_native_bridge.h"
int fixture_init(struct hia_runtime_statx_native_anchor *anchor) {
    return hia_runtime_statx_native_init(anchor);
}
uint32_t fixture_stat(hia_runtime_byte_image image,
    struct hia_runtime_statx_native_anchor *anchor, uint64_t mode, int descriptor,
    const void *path, uint64_t path_bytes, void *output, uint64_t capacity) {
    return runtime_statx_metadata_native(image, anchor, mode, descriptor,
                                        path, path_bytes, output, capacity);
}
