// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_STATX_METADATA_NATIVE_BRIDGE_H
#define HIA_STATX_METADATA_NATIVE_BRIDGE_H
#include <stddef.h>
#include <stdint.h>
#include "borrowed_bytes_carrier.h"

/* New private native ABI: this is not the old zero-argument global-cell ABI.
 * Startup reserves exactly one stable, zero-initialized 32-byte anchor in its
 * process-owned RW control. It initializes it before publishing any borrower.
 * Every metadata consumer receives that same capability. Public arguments may
 * neither supply nor select an anchor. No leaf creates, resets, frees or moves it.
 * init is a startup operation, not a concurrent publication primitive.
 */
struct hia_runtime_statx_native_anchor {
    uint64_t self;
    uint64_t magic;
    unsigned char value;
    unsigned char reserved[15];
};
_Static_assert(sizeof(struct hia_runtime_statx_native_anchor) == 32, "native anchor size");
_Static_assert(offsetof(struct hia_runtime_statx_native_anchor, value) == 16, "native atomic byte");

/* Return 0 or EINVAL (22). Re-initializing the same admitted anchor does not
 * reset its atomic byte. load/store validate immutable header/reserved bytes
 * without loading the value. Only load performs the one relaxed byte load;
 * store performs the one relaxed byte store. No cache reset exists in production.
 */
int hia_runtime_statx_native_init(struct hia_runtime_statx_native_anchor *);
int hia_runtime_statx_native_validate(struct hia_runtime_statx_native_anchor *);
int hia_runtime_statx_native_load(struct hia_runtime_statx_native_anchor *, uint64_t *);
int hia_runtime_statx_native_store(struct hia_runtime_statx_native_anchor *, uint64_t);

/* Same image/mode/fd/path/output arguments as the original C carrier; the
 * second argument explicitly borrows the new process-anchor capability.
 * The HIA owner alone decides actions, both load times, fallback, errors and
 * the complete 224-byte PJRSMR01 result. The descriptor remains borrowed.
 * Input/path/output buffers must satisfy their ordinary readable/writable spans.
 */
uint32_t runtime_statx_metadata_native(hia_runtime_byte_image,
    struct hia_runtime_statx_native_anchor *, uint64_t mode, int descriptor,
    const void *path, uint64_t path_bytes, void *output, uint64_t output_capacity);

#ifdef HIA_STATX_NATIVE_OBSERVED
/* Test build only, before or between owned tests; absent from production text. */
int hia_runtime_statx_native_set_observed(struct hia_runtime_statx_native_anchor *, unsigned int);
#endif
#endif
