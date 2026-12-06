// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_PROFILE_CAPABILITY_NATIVE_BRIDGE_H
#define HIA_POOL_PROFILE_CAPABILITY_NATIVE_BRIDGE_H
#include "pool_profile_native_support.h"

struct pool_profile_capability_native_images {
    pool_image capability, specification, file, resolution, directory;
    pool_image hosts, policy, sha_stream, error_text, metadata;
};

/* This is an installed owner's private capability, never a wire parameter.
 * enter/leave coordinate ALL users of this same actual extra engine, including
 * its original slot-11 consumers. The successful enter remains held across the
 * original query and the entire borrowed-output copy; neither operation yields
 * an async continuation. A Profile-local lock is insufficient. Both callbacks
 * return their entire u64 register: zero means success. A failed enter must not
 * retain a lease. leave releases it on every path after a successful enter.
 * Engine, callbacks and serial_context outlive the Profile and every verifier.
 */
struct pool_profile_installed_query_capability {
    void *actual_engine;
    void *serial_context;
    uint64_t (*enter)(void *serial_context);
    uint64_t (*leave)(void *serial_context);
};
struct pool_profile_native;

/* All inputs are private startup capabilities except the copied path bytes.
 * initial_envp is the actual process environment vector, retained unchanged for
 * this capability's lifetime. Each operation observes its current SSH_AUTH_SOCK
 * value through that vector; no caller-supplied environment snapshot is used.
 * metadata_anchor is the unique process anchor, never initialized here.
 *
 * The return is zero only when out owns a complete HPOPCP01 response. A policy
 * or I/O error is that response's status=1 and leaves *profile=NULL. Resource or
 * invalid-ABI returns leave both empty. A successful load additionally creates
 * an immutable Profile and a separately owned immutable load view. out must be
 * zero-initialized and profile must point to an empty pointer slot.
 */
uint64_t runtime_pool_profile_create_native(
    const struct pool_profile_capability_native_images *,
    const struct pool_profile_installed_query_capability *, const char *const *initial_envp,
    struct hia_runtime_statx_native_anchor *metadata_anchor,
    const void *path, uint64_t path_bytes,
    struct pool_profile_native **profile, struct pool_native_result *out);

/* mode=1 verify_files, 2 verify_files_checked, 3 verify_boundaries.
 * mode1 requires a zero deadline. Other modes use the same absolute u128
 * monotonic nanosecond deadline and borrowed atomic-u64 stop flag at every
 * original check_current point; no new deadline or timer is created here.
 * Each verifier has an independent workspace. The installed query capability
 * must provide the cross-consumer serial lease described above.
 */
uint64_t runtime_pool_profile_verify_native(const struct pool_profile_native *,
    uint64_t mode, uint64_t deadline_low, uint64_t deadline_high,
    const uint64_t *stop, struct pool_native_result *out);
uint64_t runtime_pool_profile_view_native(const struct pool_profile_native *,
    const void **borrowed, uint64_t *bytes);
/* Quiescent: all verifiers and all view loans must have ended before free.
 * No borrowed engine, envp, serial owner or metadata anchor is released. */
uint64_t runtime_pool_profile_free_native(struct pool_profile_native *);
uint64_t runtime_pool_profile_result_free_native(struct pool_native_result *);

#ifdef HIA_POOL_CAPABILITY_NATIVE_OBSERVED
typedef void (*pool_profile_capability_observer)(void *, uint64_t,
    const uint64_t *, void *, uint64_t);
/* Test-only action observations. They are absent from the production image. */
uint64_t runtime_pool_profile_create_observed_native(
    const struct pool_profile_capability_native_images *,
    const struct pool_profile_installed_query_capability *, const char *const *,
    struct hia_runtime_statx_native_anchor *, const void *, uint64_t,
    struct pool_profile_native **, struct pool_native_result *,
    pool_profile_capability_observer, void *);
uint64_t runtime_pool_profile_verify_observed_native(const struct pool_profile_native *,
    uint64_t, uint64_t, uint64_t, const uint64_t *, struct pool_native_result *,
    pool_profile_capability_observer, void *);
#endif
#endif
