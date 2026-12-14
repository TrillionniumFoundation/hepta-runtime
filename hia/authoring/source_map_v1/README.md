# Native HIA source-map core

Three native HIA components implement the original Runtime source-map algorithms
from commit `8da8ca25a59c186c155d9456ae17bd3836e53dd5`.

| Component | Native calls | Complete native/VM buffer comparisons | Original Rust requests |
| --- | ---: | ---: | ---: |
| content: UTF-16 line index and offsets | 288 | 287 | 261 |
| mappings: VLQ, coordinate state and stable sorting | 653 | 646 | 214 |
| query: sorted-row position lookup | 285 queries + 12 stable-sort calls | 289 | 266 |

The query gate includes 48 native sort-to-query byte transfers and eight complete
199,999/200,000-row input tables. Totals are 1,238 native calls and 1,222 complete
native/VM buffer comparisons. The 16 large controls use actual native/original-Rust
comparisons and are not counted as VM comparisons.

These counts do not qualify every maximum-size output. A complete 1,000,000-line
content table needs 16,000,064 output bytes; a complete 200,000-row mappings sort
needs 9,600,032 output bytes and 9,600,256 workspace bytes. Those materializations
exceed the retained observers' 1 MiB output/workspace limits and remain unverified.
The eight complete large query inputs remain qualified as documented: query reads
up to 9,600,064 input bytes and returns at most 256 selected rows.

The algorithms execute in HIA machine images. Python is used for authoring and
qualification; the original Rust oracle is only a test reference. The packages
include source, build recipes, complete original results and bounded native-case
archives. Oracle binaries and Cargo caches are regenerated.

## Reproducible dependencies

Use Hepta `09b54a915d22d268cb8912600b91783923da9c87` and the explicit 646,696-byte
development B3 compiler, SHA-256
`6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`.

The original build observation contained an extra test-source inventory entry in
one helper contract. The four imported helpers and separately invoked native child
were subsequently taken from the exact Hepta commit and checked with a 49-file
fixed input set. All three components were rebuilt with the original guards and
budgets; every image is byte-identical to its qualified image. See
[the fixed-dependency build proof](fixed-dependency-rebuild/BUILD.json).
The authoritative job `1a27448b7d2-10ced-18895` succeeded with exit 0 and complete,
durable output. Original qualification reports are retained unchanged.

[The original oracle recipe](oracle/README.md) preserves 23 original source-map
tests and checks 110 locked dependencies against the original Runtime lockfile.
Four unrelated file tests are outside that test filter. A second build directory
was used for final comparisons. The query package carries its explicit original
query visibility adapter. Rebuilt debug ELF identities are validated through their
source, dependency, test and actual-binary manifests.

## Integration scope

Public JSON admission, indexed sections, complete report construction, cancellation
and MCP routing remain separate work. The fixed Hepta dependency has capabilities
not all present in the observed main `29ce89eda8ecfaf914f458db23f361bee2314cf7`.

This increment does not change public tool registration or the default runtime.
Public-route qualification, production activation, whole-runtime replacement and
old-stack removal remain false. Each component README documents its ABI, limits
and exact reproduction commands. Paths in historical receipts describe their
original runs; new runs use explicit fresh output directories.
