# HIA indexed source-map report encoder, version 1

This is a separate pure HIA stage-2 encoder for the completed SMIXOUT1 indexed
decoder. Its native entry validates a bounded private carrier, selects a page,
checks query quota, observes embedded UTF-16 positions, measures the complete
response, and emits the original compact report JSON. Source names, roots,
local indexes, section pointers, mapping rows, content indexes, query results
and both SHA-256 identities are transported from actual native components.
The encoder performs no filesystem lookup, URL resolution, or JavaScript execution.

The regular kind-0 encoder remains a separate immutable component. This module
accepts only carrier kind 1. Kind 1 identifies the SMIX container format; a
regular map decoded by SMIX still produces the original public `indexed:false`.

## Fixed inputs and scope

The author and build scripts require the 50 exact official Hepta files in
HEPTA_INPUTS.json from commit
`09b54a915d22d268cb8912600b91783923da9c87`. This is an immutable dependency,
not a claim that an arbitrary current Hepta main is compatible. The development
B3 image must be exactly 646,696 bytes with SHA-256
`6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`.
The original compiler limits remain 128 functions, 1,536 blocks, 8,192
operations, at most 256 blocks per function and 16 block parameters.

The generated module has 38 functions, 599 blocks and 3,771 operations.
Its HIA source is 211,315 bytes, SHA-256
`4324d339d22f0958149bf94f24cd6edbc37f5c1abd06a5773cb2683157f64d78`.
Its native image is 247,192 bytes, SHA-256
`58b49d8dc75bcfcd7dafe995f3f9f518d0c5749c72c6e94fac677ef5c757c8e0`.
The canonical string writer comes from the fixed official
`tools/generate_hia_json_canonical.py`; its two selected functions retain
their original escaping control flow and constants. The author records a
reverse-AST equality proof for the single read-buffer adaptation.

The original report oracle comes from hepta-runtime commit
`8da8ca25a59c186c155d9456ae17bd3836e53dd5`. Its complete original functions,
tests and assertions are preserved. The indexed oracle verifier checks actual
source prefixes and adapters, the original 23-test set and successful logs,
the 110-package exact subset of the original Cargo.lock, and the observed
binary. It accepts a fresh independently built binary only after those source,
dependency and test receipts pass.

This package qualifies a component and a test carrier. Python frames native
calls and copies already-produced bytes for the independent differential gate;
it does not construct expected reports or semantic source/mapping rows.
The standard SMAP header in the carrier is a private framing operation over
the exact native SMIX mapping bytes. It is not a qualification of complete
production HIA orchestration. Public route registration, production admission,
whole-runtime replacement and old-stack removal remain false.

## HSRP0001 kind-1 input

The input is at most 64 MiB. All words are unsigned little-endian 64-bit values.
The first 256 bytes contain:

| Byte | Meaning |
|---|---|
| 0 | ASCII HSRP0001 |
| 8 | Version 1 |
| 16 | Exact complete carrier bytes |
| 24 | Kind 1 |
| 32 | Generated position present, 0 or 1 |
| 40, 48 | Requested one-based line and zero-based column |
| 56 | Zero |
| 64, 72 | Actual request HSRO0001 offset and extent 192 |
| 80, 88 | Actual successful SMIXOUT1 offset and complete extent |
| 96, 104 | Standard sorted SMAPOUT1 offset and complete extent |
| 112, 120 | Actual SMQOUT01 query offset and extent, or zero/zero |
| 128, 136 | Source descriptor table offset and source count |
| 144 through 248 | Zero |

Referenced component offsets are at least 256 and eight-byte aligned.
Absent generated position requires zero requested coordinates and zero query
descriptor. Present line is nonzero and at most u32::MAX; column may equal
u32::MAX. With no sources the descriptor-table offset is zero.

Each 32-byte per-source descriptor is
`[HSMI offset, HSMI extent, HSRO(content) offset, 192]`. An absent embedded
content value has four zero words. Empty embedded content remains present and
has real HSMI and HSRO records. Identical immutable content payloads may be
shared by multiple descriptors. HSMI uses prior-lines zero, query disabled,
undefined query offset, and its complete native UTF-16 line table.

SMIXOUT1 keeps its frozen 256-byte header, 112-byte source records, 48-byte name
records, 48-byte sorted mapping rows, parallel 16-byte mapping-section records
and UTF-8 pool. The encoder compares every copied SMAP row with its SMIX row.
It verifies pool ranges and UTF-8 boundaries, section-pointer syntax and depth,
global/local index bounds, content-index structure, counts and nullable fields.
Mapped source/name section pointers must equal the mapping's section pointer.
Generated global line is less than u32::MAX; generated global column may equal
u32::MAX after a legal indexed offset.

The encoder uses each source record's own root, local index and section pointer,
each name record's local index and section pointer, and the parallel section
record at the mapping's global sorted index. Query rows use their matching
global start index so coincident records retain their own exact section data.

These checks are structural. This module does not cryptographically authenticate
caller-selected component records, reparse the JSON, recompute a supplied content
index, or recompute the supplied hashes. Production composition must supply the
actual native producer outputs under its own validated ownership contract.

## HSRJ0001 output, errors and observation profile

Successful return is zero. The output starts with the 32-byte header
`HSRJ0001, version=1, exact_JSON_bytes, reserved=0`, followed by the exact
compact UTF-8 report. Unused output tail bytes remain unchanged.
The original report error order is offset, then query count, then response size:

| Return | Meaning |
|---|---|
| 16 | source-map offset exceeds selected collection |
| 17 | source-map query has more than 256 coincident mappings |
| 18 | source-map response exceeds 1 MiB; reduce the selected page |
| 224 | Private output or workspace capacity is insufficient |
| 225 | Private component framing or cross-component invariants differ |

Every error preserves the complete caller output. The encoder first measures
without writing output, enforces the exact one-MiB JSON limit, checks capacity,
then emits the identical byte sequence. Workspace is 8,192 bytes, including a
fixed 2,953-byte literal pool. The two-pass decimal/string/JSON work runs in HIA.

The stage-2 application observer permits source up to 64 MiB, output up to
1 MiB plus 32 bytes, workspace up to 8 KiB, a 256-MiB address limit and 10 CPU
seconds. The separate upstream component observer permits source 16 MiB,
output 32 MiB and workspace 64 MiB under a 384-MiB address limit and 10 CPU
seconds. The latter is required by the already-qualified SMIX workspace and
large content indexes. Neither profile changes compiler admission or grants
a production loader. Images are sealed read/execute, source is read-only, and
all application buffers have inaccessible boundary pages.

## Executed differential evidence

The authoritative full gate completed successfully with 214 native report
calls, 206 complete native/Core VM comparisons, 40 actual original Rust report
requests and 174 private carrier controls. The original report cases include
34 successes and six refusals. A separate actual original Rust request
calibrates the exact response-size boundary. The test carrier executed 109
native upstream calls (57 request/identity, 27 indexed, 19 query and 6 content);
these are recorded separately from the 214 report-encoder calls.

The final qualification report is 176,716 bytes, SHA-256
`5a26b203ee8ba60d572ce9c5f2c21baa8d865fc62007b0c4e077f0d0baefaa17`.
The native fixture manifest is 118,130 bytes, SHA-256
`85d857149e6cd409f397b1890e2def0300aee2e8a3f188ed6db216aaf3bfd99b`.
The full job is `1a275205306-10ced-19bd4`, with confirmed terminal
`succeeded` and exit code zero.

Eight report cases are native-only: 16,384 sources; 16,384 names; 200,000
mappings; one million embedded lines; the three response-size boundary cases;
and the exact 64-MiB private carrier. The eight-MiB raw map is parsed and hashed
by the actual upstream native images and original Rust; its small decoded
carrier is independently executed by the report Core VM. This does not claim
an eight-MiB upstream parser VM run.

The separate nine-case smoke gate is historical and is not added to these
totals. A first smoke fixture incorrectly placed sourceRoot on an indexed
root; both native SMIX and original Rust rejected the mixed fields. Only
that test fixture was corrected. The authored HIA and native image remained
unchanged through the final full gate.

Raw original report bytes are sliced directly from the actual Rust JSONL
envelope; they are not decoded and re-encoded as expected output. Successful
reports are compared byte-for-byte. Refusals compare the actual unchanged Rust
message against returns 16, 17 and 18 and require every output byte unchanged.
Every included Core VM run compares the complete read-only input, complete
output including sentinel tail, and complete workspace against native execution,
and checks that owned buffers and loans do not escape.

The corpus includes all four collections; empty indexed roots and empty child
maps; regular roots transported through SMIX; nested section and local-index
records; negative generated deltas and stable coincident rows; escaping and
Unicode; missing, null and empty content; UTF-16 surrogate interiors and line
ends; source-root separation and ignore precedence; exact u32 generated
coordinate boundaries; depth eight; 256 sections; 16,384 sources/names;
200,000 mappings; one million embedded lines; 256 and 257 coincident query
records; offset-before-query and query-before-response priority; exact one-MiB
response minus one, equal and plus one; and the admitted eight-MiB raw map.

Private controls cover malformed/truncated headers, table extents and reserved
words, invalid UTF-8/pointers, local/global indexes, section grammar and copied
row disagreement, content/query descriptors, coordinates, output/workspace
capacity, exact-capacity output and an exact 64-MiB carrier. Large cases explicitly
marked native-only are not claimed as Core VM observations.

## Reproduction

Author and build with the exact external dependencies:

```sh
python3 -I -B author_report.py --hepta /absolute/Hepta09 --output /new/authored
python3 -I -B build_report.py --hepta /absolute/Hepta09 \
  --compiler /absolute/B3.image.bin \
  --source /new/authored/source_map_report_indexed_v1.hepta --output /new/native
```

The portable replay command verifies every packaged file, reconstructs the
split fixture archive, builds the exact HIA source and image from the fixed
external Hepta09/B3 inputs, and replays all 214 report cases and 206 Core VM
comparisons:

```sh
python3 -I -B reproduce_report.py --hepta /absolute/Hepta09 \
  --compiler /absolute/B3.image.bin --output /new/replay
```

That replay uses retained original Rust and native upstream observations; it
does not claim to rerun Rust or the upstream producer images. A separate fresh
fixture run is supported by `prepare_fixtures.py` with explicit
`--oracle-build-manifest`, `--oracle-base`, `--indexed-package`,
`--request-image`, `--indexed-image`, `--content-image` and
`--query-image` paths. The original-oracle recipe and verifier are the fixed
published indexed package dependency. Fresh reports must then pass
`qualify_report.py --private-controls`; retained and fresh observations must
remain distinguishable.

The eight MiB raw-map fixture is transported only to the actual native request
and SMIX producers and unchanged Rust oracle. Stage-2 receives the decoded
carrier, which need not retain ignored whitespace from the raw map.

All source, scripts, images, manifests and complete retained case archives are
bound by SHA-256 and Git object identifiers in the publication manifest. No
Rust ELF, Cargo target directory, credentials or unrelated working tree is
included. The immutable original Rust recipe remains a separate published
dependency.
