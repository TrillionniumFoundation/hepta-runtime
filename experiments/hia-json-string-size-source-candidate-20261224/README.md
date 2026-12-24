# Native HIA bounded compact JSON string byte count

Ports the string-only computational case of the original Runtime
serialized_json_size writer. The input is already valid UTF-8; the result
is the compact JSON encoded string byte length, not an encoded string or a
general JSON object/array serializer. This component neither validates UTF-8
nor changes the original writer/Runtime path.

The exact original serde_json 1.0.151 crate is bound to Cargo.lock and its
archive checksum. Its complete 256-entry escape classification is extracted
from original ser.rs. An all-u8 SMT source-equation check and six bounded
loop arithmetic/range checks are UNSAT. Actual native x86-64 HIA execution
calls all 256 byte helper cases and 5,261 complete input strings, comparing
each with the original Runtime ByteCounter + exact stock serde_json writer
and independent byte-table count. Input bytes remain unchanged, maximum
1 MiB input including the control-byte worst case. The fixed foreign
extent and valid caller allocation are unchanged; arbitrary native
machine refinement is not proven.

Replay from the Runtime repo root with the exact previous toolchain and
stock dependency builds:

    python -B experiments/hia-json-string-size-source-candidate-20261224/verify_json_string_size.py HEPTA . experiments/hia-json-string-size-source-candidate-20261224/json_string_size.hepta RUSTC STOCK_DEPS_DIR SERDE_JSON_1_0_151_CRATE NEW_OUTPUT_DIR

The pinned crate SHA must match Cargo.lock and the prior compiled
serde/serde_json dependency file identities are retained. No performance
claim from the stock debug-dependency reference.
