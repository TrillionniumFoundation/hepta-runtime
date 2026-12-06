// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_PROCESS_IDENTITY_NATIVE_BRIDGE_H
#define HIA_POOL_PROCESS_IDENTITY_NATIVE_BRIDGE_H
#include "pool_profile_native_support.h"

struct pool_process_identity_images { pool_image identity, metadata, error_text; };
/* Private, synchronous identity observation of the original u32 PID domain.
 * No caller-supplied /proc root, expected identity or FD is accepted. Startup
 * lends the same process metadata anchor; this call neither initializes nor
 * resets it. The HIA owns both std file-read loops and every semantic choice.
 *
 * out must initially be all zero. Return 0 transfers one read-only owned frame:
 * HPOIR001, outcome, error_kind, raw_errno, birth, uid, dev, ino, argv_bytes,
 * diagnostic_bytes, six reserved-zero u64s; then raw argv and diagnostic bytes.
 * The HIA logical return is 128; the frame's full extent is independent u64.
 * error_kind 1=I/O, 2=UTF8, 3=missing stat delimiter, 4=missing birth field,
 * 5=empty integer, 6=invalid integer digit, 7=overflow, 8=fallible allocation.
 * On any semantic error, identity fields and argv length are zero. Infallible
 * allocator exhaustion cannot be represented as an original Rust Result:
 * mechanical RESOURCE is separate from this semantic frame and must never be
 * relabelled as a successfully observed identity or a Rust diagnostic.
 * All opened FDs belong to this invocation and are closed, without close EINTR
 * retry, before either an owned frame or a private protocol/resource return.
 */
uint64_t runtime_pool_process_identity_native(const struct pool_process_identity_images *,
    struct hia_runtime_statx_native_anchor *, uint64_t pid, struct pool_native_result *out);
uint64_t runtime_pool_process_identity_result_free_native(struct pool_native_result *);

#ifdef HIA_POOL_PROCESS_IDENTITY_OBSERVED
/* Test-only before/after action observer. It is absent from production. */
typedef void (*pool_process_identity_observer)(void *, uint64_t, const uint64_t *, void *, uint64_t);
uint64_t runtime_pool_process_identity_observed_native(const struct pool_process_identity_images *,
    struct hia_runtime_statx_native_anchor *, uint64_t, struct pool_native_result *,
    pool_process_identity_observer, void *);
#endif
#endif
