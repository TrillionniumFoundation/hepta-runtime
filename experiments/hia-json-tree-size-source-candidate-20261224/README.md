# Bounded HIA typed JSON tree compact-size calculation

Read-only HIA v9 candidate for the original Runtime ByteCounter +
serde_json compact writer, covering null, booleans, full unsigned/signed
64-bit integers, strings, nested arrays and maps. Input is a typed
preorder byte packet, HJSZ0002, not raw JSON text. Each record is a one
byte tag (0 null, 1 false, 2 true, 3 u64, 4 i64 bits, 5 string, 6 array,
7 object) followed by a little-endian 8-byte payload; strings then have
payload bytes. Other scalar payloads must zero. Container payload is the
child/pair count. Maximum 255 array children, 127 object pairs, eight
simultaneously active pending stack frames. Strings must already be
valid UTF-8, and maps originate from a typed Value with unique keys.
Floating-point values are unsupported. The diagnostic must not be
treated as a general raw JSON parser or validator.

HIA owns the bounded read-only traversal, structure stack and object
key/value position checks, formatting counts, exact numeric decimal
width and string escaping counts. It returns 0xffffffff on malformed
checked packet condition. Actual 2017 stock original Rust Value writer
calls and 2017 native HIA tree calls are identical (including a 1 MiB
packet), 14 actual malformed conditions refused with unchanged input.
The actual invalid UTF-8 precondition violation returns a count rather
than refusal; retain this limitation, not a validated raw-input claim.
Two prior helpers are exactly equal, with 16 independent source stack,
numeric and range obligations; whole native ISA refinement not proven.

Replay using exact stock prior dependency libraries:

    python -B experiments/hia-json-tree-size-source-candidate-20261224/verify_json_tree_size.py HEPTA . experiments/hia-json-tree-size-source-candidate-20261224/json_tree_size.hepta experiments/hia-line-id-format-source-candidate-20261224/line_id_format_scalar.hepta experiments/hia-json-string-size-source-candidate-20261224/json_string_size.hepta RUSTC STOCK_DEPS_DIR NEW_OUTPUT_DIR

No production Runtime route, ownership/ABI changes or actual file edits.
