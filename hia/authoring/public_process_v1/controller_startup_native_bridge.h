// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_CONTROLLER_STARTUP_NATIVE_BRIDGE_H
#define HIA_CONTROLLER_STARTUP_NATIVE_BRIDGE_H
#include "statx_metadata_native_bridge.h"

struct hia_startup_text_images {
    hia_runtime_byte_image startup,role,manifest,sha256,manifest_error;
    hia_runtime_byte_image canonical,metadata;
};
struct hia_startup_text_mapping {
    void *mapping;
    uint64_t mapped_bytes;
    unsigned char *bytes;
    uint64_t capacity;
};
struct hia_startup_text_trace { uint64_t phase,ordinal,code,output_bytes; };

/* The native process entry borrows its actual initial environment vector and
 * AT_SECURE value. It initializes its single anchor before startup and retains
 * that anchor for every subsequent metadata borrower. These private process
 * capabilities are never decoded from a public tool request or manifest.
 */
struct hia_startup_text_process {
    const char *const *environment;
    uint64_t secure;
    struct hia_runtime_statx_native_anchor *metadata_anchor;
};

/* Same publication/mapping/descriptor custody as the original startup C
 * carrier; the new images/process arguments explicitly provide native owners.
 * A SHORT without publication rolls back this call; it is not a continuation
 * that can be resumed by reopening paths. The actual public caller must give
 * the proved complete diagnostic capacity in its one startup transaction.
 */
uint32_t runtime_controller_startup_text(const struct hia_startup_text_images *,
    const void *,uint64_t,void *,uint64_t,void **,
    struct hia_startup_text_mapping *,struct hia_startup_text_trace *,uint64_t,uint64_t *,
    const struct hia_startup_text_process *);
void runtime_controller_startup_unmap_text(struct hia_startup_text_mapping *);

uint32_t runtime_controller_startup_effect_text(void *,uint64_t,void **,
    const struct hia_startup_text_images *,const struct hia_startup_text_process *);
uint32_t runtime_controller_role_file_effect_text(void *,uint64_t,const char *,
    hia_runtime_byte_image,hia_runtime_byte_image,struct hia_runtime_statx_native_anchor *);
#endif
