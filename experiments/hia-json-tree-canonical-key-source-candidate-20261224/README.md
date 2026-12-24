# Explicit canonical object-key validation for HIA typed JSON tree sizing

HJSZ0003 is a new explicit bounded typed packet version. It preserves
the old HJSZ0002 candidate and actual refusals, but requires each map's
UTF-8 keys to be strictly increasing in unsigned byte lexicographic
order. Producer can sort keys without changing compact JSON size.
Duplicate/out-of-order object keys now explicitly refuse. Source
maintains previous-key record offsets in a three-u64 packed 192-bit
stack aligned with existing eight active pending frames. On consuming
last child, previous parent key history is restored. No mutable workspace.

Actual 4,019 native x64 compact tree-size calls all match the exact
original Rust serde Value writer, up to 1 MiB packet including deeply nested
and long shared-prefix keys. Fourteen malformed packet cases refuse,
including old magic, duplicate ASCII/empty/Unicode keys, wrong prefix
or byte order, duplicate/out-of-order key after returning from nested
object, inner duplicate, invalid UTF-8 key, wrong key type, truncation,
active stack overflow and trailing record. All input unchanged.
Nine other source function bodies from #679 unchanged. Eleven local
bitvector obligations check three-limb push/pop, no loss under all eight
depth cases, and preserved upper history when updating top key offset.
The exact source generator and independent verification are retained.
This is not complete machine refinement or proof of arbitrary raw JSON.

Replay:

    python -B experiments/hia-json-tree-canonical-key-source-candidate-20261224/add_sorted_keys_profile.py experiments/hia-json-tree-utf8-source-candidate-20261224/json_tree_utf8_size.hepta NEW_HJSZ0003_SOURCE
    python -B experiments/hia-json-tree-canonical-key-source-candidate-20261224/verify_json_sorted.py HEPTA NEW_HJSZ0003_SOURCE experiments/hia-json-tree-utf8-source-candidate-20261224/json_tree_utf8_size.hepta EXACT_PRIOR_RUST_REFERENCE_SO NEW_OUTPUT_DIR

Valid UTF-8 continues to be checked by existing HIA state machine.
Floats, raw JSON text parsing, unrestricted nesting/cardinality and
installed Runtime routes remain out of scope. No previous source profile
or production ABI modified.
