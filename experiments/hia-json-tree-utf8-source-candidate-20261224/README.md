# Native HIA UTF-8 validation for bounded typed JSON tree sizing

Closes the explicit invalid-UTF8 caller-precondition limitation of #678
for this bounded typed packet. The checked source owns an explicit UTF-8
starter/continuation state machine, including overlong/surrogate/out-of-
range restrictions and incomplete ending refusal. All seven other source
function bodies are exact previous bodies, and the tree dispatcher differs
only in checking the string result refusal before adding a size.

Three local source obligations include the all-256 starter-state equation
and bounded continuation/read progress. Actual exhaustive native comparison
with independent stock Rust str::from_utf8 + original Runtime serde writer:
all 256 single-byte inputs, all 65,536 two-byte inputs, all 1,112,064 valid
Unicode scalar encodings, 10,000 random bytestrings plus explicit boundary/
maximum extent cases. **1,187,866** actual native UTF-8 inputs match original
Rust references, 56,088 actual invalid UTF-8 byte sequences refuse,
1,131,778 actual valid results. Also 2,017 original tree regression cases
and 15 actual structural refusals (including invalid UTF-8 object key).
No input bytes change. All 256 lead states directly called and compared.

This is bounded typed HJSZ0002 tree size, not raw JSON text parsing.
Maps still originate from canonical Value with unique keys; floating
point remains unsupported. This finite execution and source checks do
not constitute full native machine refinement or universal parser safety.

Replay with same stock Rust dependency builds and exact prior HIA #678 source:

    python -B experiments/hia-json-tree-utf8-source-candidate-20261224/verify_json_utf8.py HEPTA . experiments/hia-json-tree-utf8-source-candidate-20261224/json_tree_utf8_size.hepta experiments/hia-json-tree-size-source-candidate-20261224/json_tree_size.hepta RUSTC STOCK_DEPS_DIR NEW_OUTPUT_DIR

No production/installed Runtime route or ABI guard modified.
