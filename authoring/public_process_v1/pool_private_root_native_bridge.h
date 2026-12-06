// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
#ifndef HIA_POOL_PRIVATE_ROOT_NATIVE_BRIDGE_H
#define HIA_POOL_PRIVATE_ROOT_NATIVE_BRIDGE_H
#include "pool_profile_capability_native_bridge.h"
#include "pool_profile_directory_native_bridge.h"
#include "pool_entropy_native_bridge.h"

struct pool_private_root_images {
    pool_image root, entropy, policy, directory, metadata, error_text;
};
struct pool_private_root_native;

/* Private startup API. Profile is the actual immutable Profile capability;
 * neither a caller-provided path/stamp nor an environment snapshot is accepted.
 * The two already-initialized process anchors are borrowed and never reset.
 * out and *root must initially be empty. Zero returns a complete HPORR001
 * owned response; status=0 additionally publishes the retained root capability.
 * A semantic create failure leaves *root NULL. An unpinned created path remains
 * for reconciliation, exactly as in PrivateRoot::create.
 * A resource failure after the root became pinned first runs original Drop.
 * If that cleanup itself cannot complete, a NONZERO return may leave *root
 * non-NULL: the caller must retain that capability and its FD custody. It must
 * never overwrite it or infer that a nonzero return means no owned resources.
 */
uint64_t runtime_pool_private_root_create_native(const struct pool_private_root_images *,
    const struct pool_profile_native *, struct pool_entropy_anchor *,
    struct hia_runtime_statx_native_anchor *, struct pool_private_root_native **,
    struct pool_native_result *out);
/* Calls are synchronous and exclusive on this root. Original metadata and
 * cleanup order is HIA-owned. Verify failure does not destroy the root.
 * remove_empty is only the original final verify + contextual remove_dir;
 * the pool must first drain validators, masters and child custody itself.
 */
uint64_t runtime_pool_private_root_verify_native(struct pool_private_root_native *, struct pool_native_result *);
uint64_t runtime_pool_private_root_drop_native(struct pool_private_root_native *, struct pool_native_result *);
uint64_t runtime_pool_private_root_remove_empty_native(struct pool_private_root_native *, struct pool_native_result *);
/* Borrowed immutable successful create view; expires at drop/free. */
uint64_t runtime_pool_private_root_view_native(const struct pool_private_root_native *, const void **, uint64_t *);
/* Quiescent. Performs original Drop if still live, then releases owned storage.
 * If protocol/resource failure prevents completing Drop, retains the capability
 * and its FD ledger and reports that failure; the caller must retain custody.
 */
uint64_t runtime_pool_private_root_free_native(struct pool_private_root_native *);
uint64_t runtime_pool_private_root_result_free_native(struct pool_native_result *);

#ifdef HIA_POOL_PRIVATE_ROOT_OBSERVED
typedef void (*pool_private_root_observer)(void *, uint64_t, const uint64_t *, void *, uint64_t);
uint64_t runtime_pool_private_root_create_observed_native(const struct pool_private_root_images *,
    const struct pool_profile_native *, struct pool_entropy_anchor *,
    struct hia_runtime_statx_native_anchor *, struct pool_private_root_native **,
    struct pool_native_result *, pool_private_root_observer, void *);
#endif
#endif
