#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Append one private identity accessor; inverse returns the entire Root TU."""
import hashlib
PIN = "554192952549258eed6e9f322f73893625dc9f66e825994aee2e032d2b2bcc59"
APPEND = b'''
/* Private Core capability check. Callers must retain the real Root and Profile
 * and serialize this borrowed read with Root destruction. No snapshot/FD can
 * satisfy this exact object identity and shared metadata-anchor check. */
uint64_t runtime_pool_private_root_core_identity_native(
    const struct pool_private_root_native *root,
    const struct pool_profile_native *profile,
    const struct hia_runtime_statx_native_anchor *anchor) {
    if (!pr_valid(root) || root->poisoned || root->profile != profile ||
        root->metadata_anchor != anchor || root->initial_view.base == NULL ||
        root->work.capacity < 512 || pr_word(root->work.data + 40) != 1 ||
        !pr_has_fd(root, pr_word(root->work.data + 128))) return POOL_INVALID;
    return 0;
}
'''
def derive(original):
    assert len(original) == 19681 and hashlib.sha256(original).hexdigest() == PIN
    result=original+APPEND
    assert result[:-len(APPEND)]==original and result[-len(APPEND):]==APPEND
    return result,dict(schema="hepta.runtime.pool-core-root-accessor-inverse.v1",
        original_bytes=len(original),original_sha256=PIN,append_bytes=len(APPEND),
        append_sha256=hashlib.sha256(APPEND).hexdigest(),result_bytes=len(result),
        result_sha256=hashlib.sha256(result).hexdigest(),original_complete_prefix_unchanged=True,
        new_accessor_qualified=False,old_root_qualification_relabelled=False)
