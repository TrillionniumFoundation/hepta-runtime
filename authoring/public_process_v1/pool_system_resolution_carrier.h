// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_SYSTEM_RESOLUTION_CARRIER_H
#define HIA_POOL_SYSTEM_RESOLUTION_CARRIER_H
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include "statx_availability_carrier.h"

typedef uint64_t (*hia_pool_resolution_image)(const void *, uint64_t,
    void *, uint64_t, void *, uint64_t);
struct hia_pool_resolution_images {
    hia_pool_resolution_image resolution;
    hia_pool_resolution_image policy;
    hia_pool_resolution_image error_text;
    hia_pool_resolution_image metadata;
};
struct hia_pool_resolution_result {
    unsigned char *bytes;
    uint64_t extent;
    uint64_t effects;
    uint64_t opens;
    uint64_t stats;
    uint64_t readlinks;
    uint64_t closes;
    uint64_t live_handles_at_terminal;
};
/* The request selects only Shell or Refusal. All path walking, link policy,
 * original stamp comparisons and descriptor cleanup choices belong to HIA. */
int hia_pool_system_resolution_run(const struct hia_pool_resolution_images *,
    struct hia_runtime_statx_cell *, const void *, uint64_t, struct hia_pool_resolution_result *);
void hia_pool_system_resolution_result_free(struct hia_pool_resolution_result *);

#ifdef HIA_POOL_SYSTEM_TEST
typedef void (*hia_pool_resolution_observer)(void *, int, const uint64_t *,
    unsigned char *, uint64_t);
/* Test-only syscall substitution exercises the complete unchanged original
 * Rust resolver against the same actual descriptor objects. Production has
 * neither a caller-selected entry path nor a syscall substitution interface. */
struct hia_pool_resolution_test_syscalls {
    int (*openat_call)(void *, int, const char *, int);
    ssize_t (*readlinkat_call)(void *, int, const char *, char *, size_t);
};
int hia_pool_system_resolution_run_observed(const struct hia_pool_resolution_images *,
    struct hia_runtime_statx_cell *, const void *, uint64_t, struct hia_pool_resolution_result *,
    hia_pool_resolution_observer, void *,
    const struct hia_pool_resolution_test_syscalls *, void *);
#endif
#endif
