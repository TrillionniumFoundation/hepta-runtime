# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Whole-source inverse of the actual installed config slot11 thunk."""
import hashlib

OLD_BYTES = 3102
OLD_SHA = "7893da7db125d245759448ef6ba35a240ddb0c90b62ff88212bf5c2e1c2b8808"
NEW_BYTES = 3107
NEW_SHA = "105355bd477088ca422a77631a745759241886c165959b44c5c8ae94c4830a92"


def derive(original):
    assert len(original) == OLD_BYTES and hashlib.sha256(original).hexdigest() == OLD_SHA
    before = original
    old = b"runtime_observation_installed_config_query"
    new = b"runtime_pool_profile_installed_config_query"
    assert original.count(old) == 5 and original.count(b"    cmp rax, 6\n") == 1
    result = original.replace(old, new).replace(b"    cmp rax, 6\n", b"    cmp rax, 3\n")
    restored = result.replace(new, old).replace(b"    cmp rax, 3\n", b"    cmp rax, 6\n")
    assert restored == before
    assert len(result) == NEW_BYTES and hashlib.sha256(result).hexdigest() == NEW_SHA
    return result, dict(original_bytes=OLD_BYTES, original_sha256=OLD_SHA,
        derived_bytes=NEW_BYTES, derived_sha256=NEW_SHA, complete_source_inverse=True,
        allowed_operations=[3, 16], same_installed_engine_slot=11,
        full_return_and_descriptor_validation_unchanged=True,
        private_serial_borrow_until_next_query=True, public_parameter_capability=False)
