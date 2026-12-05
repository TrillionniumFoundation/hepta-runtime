// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_PROFILE_FILE_CARRIER_H
#define HIA_POOL_PROFILE_FILE_CARRIER_H
#include <stdatomic.h>
#include <stdint.h>
typedef uint64_t (*hia_pool_image)(const void *, uint64_t, void *, uint64_t, void *, uint64_t);
struct hia_pool_file_images {
    hia_pool_image file;
    hia_pool_image policy;
    hia_pool_image sha_stream;
    hia_pool_image error_text;
};
struct hia_pool_file_result {
    unsigned char *bytes;
    uint64_t extent;
    uint64_t effects;
    uint64_t reads;
    uint64_t bytes_read;
    uint64_t sha_calls;
    uint64_t current_calls;
    uint64_t live_handles_at_terminal;
};
/* The stop cell is borrowed from the actual retained profile owner. Its owner
 * must outlive this synchronous call (including a detached worker call).
 * The carrier reads the cell; it never sets or clears it. All deadlines and
 * acceptance decisions remain in the HIA file/owner images. */
int hia_pool_profile_file_run(const struct hia_pool_file_images *,
    const void *, uint64_t, const _Atomic uint64_t *, struct hia_pool_file_result *);
void hia_pool_profile_file_result_free(struct hia_pool_file_result *);
#ifdef HIA_POOL_PROFILE_TEST
typedef void (*hia_pool_file_observer)(void *, uint64_t, const uint64_t *,
                                      void *, uint64_t);
int hia_pool_profile_file_run_observed(const struct hia_pool_file_images *,
    const void *, uint64_t, const _Atomic uint64_t *, struct hia_pool_file_result *,
    hia_pool_file_observer, void *);
#endif
#endif
