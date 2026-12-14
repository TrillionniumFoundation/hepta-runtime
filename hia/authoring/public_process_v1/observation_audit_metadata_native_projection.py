"""Mechanical private-anchor adaptation of the complete qualified metadata bridge."""
import hashlib

ORIGINAL_BYTES = 4821
ORIGINAL_SHA256 = "9c0c8671a9160a047a0641430a35d8083d9c12034e93bb31cd148fe283477c04"
COMBINED_BYTES = 52250
COMBINED_SHA256 = "3e7a1a770a0a5f375869c572ff288bdde73932e657ed360324179899cd298d27"
REPLACEMENTS = [
    ("private-binder-name", "jobs_audit_bind_observation_metadata".encode(), "jobs_audit_bind_observation_metadata_native".encode(), 6),
    ("explicit-private-anchor-validation", "    call hia_runtime_statx_global@PLT\n    cmp rax, r13\n    jne ja_observation_bind_invalid\n".encode(), "    mov rdi, r13\n    call hia_runtime_statx_native_validate\n    test eax, eax\n    jnz ja_observation_bind_invalid\n".encode(), 1),
    ("native-child-call", "    call runtime_statx_metadata@PLT\n".encode(), "    call runtime_statx_metadata_native\n".encode(), 1),
    ("fixed-u32-transport-comment", "    /* The fixed C effect API returns uint32_t. Canonicalize its unspecified\n".encode(), "    /* The fixed native effect API returns uint32_t. Canonicalize its unspecified\n".encode(), 1),
]

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def derive(original):
    assert len(original) == ORIGINAL_BYTES and hashlib.sha256(original).hexdigest() == ORIGINAL_SHA256
    derived = original
    for name, before, after, count in REPLACEMENTS:
        assert derived.count(before) == count and derived.count(after) == 0, name
        derived = derived.replace(before, after)
    inverse = derived
    for name, before, after, count in reversed(REPLACEMENTS):
        assert inverse.count(after) == count, name
        inverse = inverse.replace(after, before)
    assert inverse == original
    return derived, {
        "schema": "hepta.runtime.native-statx-metadata-bridge-projection.v1",
        "original": identity(original), "derived": identity(derived),
        "whole_inverse_exact": True,
        "changes": [{"name": name, "before": before.decode(), "after": after.decode(), "count": count}
                    for name, before, after, count in REPLACEMENTS],
        "original_locks_context_slots_and_fileattr_validation_preserved": True,
        "process_anchor_is_explicit_private_capability": True,
        "old_zero_argument_global_abi_preserved": False,
    }

def derive_combined(combined, original_bridge):
    assert len(combined) == COMBINED_BYTES and hashlib.sha256(combined).hexdigest() == COMBINED_SHA256
    assert combined.endswith(b"\n" + original_bridge)
    bridge, proof = derive(original_bridge)
    derived = combined[:-len(original_bridge)] + bridge
    assert derived[:-len(bridge)] + original_bridge == combined
    return derived, {"schema": "hepta.runtime.native-statx-combined-bridge-projection.v1",
                     "original": identity(combined), "derived": identity(derived),
                     "bridge": proof, "whole_inverse_exact": True,
                     "entire_original_retained_pump_and_canonical_prefix_unchanged": True}
