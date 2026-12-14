# Native HIA source-map mappings core

This component rewrites the regular-map mappings decoder from
`src/mcp/rea_source_map_parser.rs` at Runtime
`8da8ca25a59c186c155d9456ae17bd3836e53dd5`.
It also performs the stable generated-position ordering used by the report.
The HIA program performs each character decode, coordinate update, refusal,
row construction and sort. Its runtime has no Python or Rust callback,
external function, filesystem operation or network request.

## Verified result

The final original-Rust/native-HIA/Hepta-Core-VM qualification passed:

| Evidence | Observed result |
| --- | ---: |
| Original Rust input requests | 214 |
| Actual native HIA calls | 653 |
| Complete native/VM output and workspace buffer comparisons | 646 |
| Separate large resource controls, native versus original Rust | 7 |
| Original error results matched | 284 |
| Successful mapping rows compared | 6,232 |
| Private ABI controls | 25 |
| Original error classifications exercised | All 18 |
| Original Rust source-map/content tests preserved and passed | 23 |

The seven large controls cover 199,999 / 200,000 / 200,001 mappings,
999,999 / 1,000,000 / 1,000,001 generated lines, and a 4,096-row descending
mapping order. They execute the complete original Rust decoder and the actual
HIA image. The independent VM compares complete buffers in the other 646 calls.
Other cases include all 64 Base64 characters, non-ASCII and control refusals,
bounded noncanonical VLQs, signed-zero minimum values, all segment shapes,
negative generated-column deltas, coincident rows, cross-line state,
source/name prefixes, section offsets and deterministic generated maps.

Authoritative native job: `1a274264d71-10ced-1849b`, terminal `succeeded`, exit 0,
complete durable output. Final result SHA-256: `0a19fc15268665a20e8af23d153e501a87a52dd93d36650e75ec50804a73699f`.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| HIA source | 47,969 | `488506e3f0d5879eb8f8a2ec6abefad5a6f2f2c965078565889d2729733104f4` |
| Native image | 69,733 | `d4a71029516d08371c2833ede5c3b3208c7f4b3b6b94116b9948c0d662989604` |
| Explicit development B3 compiler | 646,696 | `6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3` |
| Unchanged original Rust parser | 17,915 | `201ac0637581eddad3a34af444279ce73febf5dad1d29cad28ae92d556cc8cef` |
| Rebuilt original Rust oracle used by the final gate | 39,232,952 | `fa8f93c671bcef0ad264bd65dace4a5f1ddd965527eb9cdb832a0d7425a131e7` |

The program uses HIA v8: 19 functions, 177 blocks and 798 operations.
The B3 image compiles it directly to native x86-64. The retained build receipt
binds the exact compiler, input assembly, machine image and ordinary runner.
Source authoring uses only the public Hepta Builder, CFG compactor and checked
assembler. The independent VM uses Hepta's original `hia_program_runtime`
consumer with the existing private borrowed-buffer fixture pattern.
No older Runtime HIA authoring tree is needed.

The verified Hepta dependency is the immutable commit
`09b54a915d22d268cb8912600b91783923da9c87`. All 45 loaded authoring and VM
files match that commit byte for byte; `HEPTA_INPUTS.json` records their
identities. This does not establish support by Hepta main. Its observed
`29ce89eda8ecfaf914f458db23f361bee2314cf7` tree has missing or different
dependencies, recorded separately in the same audit.

## Behavior and invariants

Base64 VLQ accepts the original alphabet and at most seven encoded digits.
The encoded unsigned value must fit 32 bits. Encoded value 1 means
`i32::MIN`; interpreting it as negative zero would admit invalid mappings.

Each segment contains exactly one, four or five fields. Generated column
starts at zero on each generated line. Source index, original line, original
column and name index continue across generated lines, following the original
validation order. Local coordinates satisfy `0 <= value < u32::MAX`.
Negative deltas remain legal when the cumulative position stays in that range.

The section line offset applies to every generated line; its column offset
applies only to the first line. A final generated column may equal
`u32::MAX`. A final generated line may not, because reports use one-based
lines. Integer overflow and one-based representation refusals remain distinct.

Whole-input validation finishes before mapping rows are published. An invalid
later segment invalidates the complete result. Growth replies carry required
byte sizes without publishing a partial mapping list. Mode 2 uses bottom-up
HIA merge sort and takes the left record on ties, preserving coincident rows.

The original limits remain 200,000 total mappings, 1,000,000 generated lines
and 16,384 cumulative source/name declarations. The supplied prior mapping
count and source/name starts carry context from preceding sections.
The private mappings byte input is bounded at 8 MiB. The actual native fixture
runner retains its 1 MiB bound per buffer; all tested large controls fit this
bound. A complete 200,000-row sort needs 9,600,032 output bytes (32 header bytes
plus 48 bytes per row) and 9,600,256 workspace bytes (256 control bytes plus 48
bytes per row). That materialization remains unverified. The large mapping-count
controls use count mode and do not establish
full sorted output. An 8 MiB mappings payload is also outside the retained fixture
acceptance results. The query component's separately qualified complete large
input tables do not qualify these mappings output/workspace requirements.

## Private ABI

Numeric words are little-endian u64. Entry uses the HIA borrowed
`(readbuf, mutbuf, mutbuf) -> u32` ABI. The 96-byte input header is followed
by the exact immutable UTF-8 mappings bytes:

| Byte offset | Field |
| ---: | --- |
| 0 | ASCII `SMAPIN01` |
| 8 | Version 1 |
| 16 | Mode: 0 = validate/count, 1 = declaration order, 2 = stable sorted order |
| 24 | Admitted source declaration count |
| 32 | Admitted name declaration count |
| 40 | Flattened source start index |
| 48 | Flattened name start index |
| 56 | Zero-based section line offset |
| 64 | Section column offset |
| 72 | Mapping count from preceding sections |
| 80 | Mappings byte count, exactly the input remainder |
| 88 | Reserved zero |

Success or a semantic refusal has a 32-byte `SMAPOUT1` header:
magic, status, new mapping count and error byte offset. Status zero denotes
success. Status 1 through 18 names the exact original Rust errors in the
composition manifest. Refusal exposes a zero mapping count. The diagnostic
offset is relative to the mappings byte string.

Each row has six words: zero-based generated line, generated column,
flattened source index, zero-based original line, original column and
flattened name index. `u64::MAX` denotes an absent optional field.
Count mode has no rows and validates the complete input.

Invalid private frames return `0xffffffff` with both mutable buffers
unchanged. Output shorter than 32 bytes returns `0xfffffffe` unchanged.
Growth returns `0xffffffd0` with the established `HGRWS002` header:
kind 1 for workspace or 2 for output, required byte size and reserved zero.
Control workspace is 256 bytes. Sorted mode needs another 48 bytes per row.
Rows need a 32-byte output header plus 48 bytes per row.

## Reproduction

Use a Hepta checkout fixed at
`09b54a915d22d268cb8912600b91783923da9c87` for `HEPTA`, the explicit B3
compiler above, and the published original-oracle recipe. `RUNTIME` must
contain the unchanged Runtime `8da8ca25a59c186c155d9456ae17bd3836e53dd5`
source set pinned by that recipe. The recipe builds offline with Rust 1.95.0
and verifies the exact original dependency closure and all original tests.

```sh
git -C HEPTA rev-parse HEAD
# Required output: 09b54a915d22d268cb8912600b91783923da9c87
python3 -I -B ORACLE_RECIPE/build_oracle.py --runtime RUNTIME --cargo CARGO --toolchain 1.95.0 --output ORACLE
python3 -I -B author_mappings.py --hepta HEPTA --output generated-v1
python3 -I -B build_mappings.py --hepta HEPTA --compiler B3.image.bin --generated generated-v1 --output native-v1
python3 -I -B qualify_mappings.py --hepta HEPTA --oracle ORACLE/frozen/hia-source-map-oracle --oracle-root ORACLE --oracle-build-manifest ORACLE/BUILD.json --output qualification-rebuilt-v1
```

All output directories must be new. A fresh run can remove or move the
packaged generated/build/qualification directories before running these commands.

The explicit build-manifest mode verifies 13 original file identities,
the complete 23-test set, original parser and parent prefixes, adapter bytes,
the 110 exact locked dependencies, captured successful build/test receipts
and the actual frozen binary bytes. It rechecks all 36 consumed evidence
files at the end. Nine negative metadata controls are retained in
`oracle-manifest-contract-check.json`.
It does not require ELF bit identity across different build directories.

For the original already frozen oracle, omitting
`--oracle-build-manifest` retains the strict legacy binary identity
`e45865979897d2b05e8586a29d14f592b03633ba12d5fac66e67ef11395e304e`.
The final gate above uses the explicitly rebuilt artifact instead.

The qualifier enforces fixed HIA source and image identities and retains
complete original Rust JSONL in gzip. The retained native-case archive
contains complete inputs, outputs, workspace bytes and child receipts.
The final report binds all case hashes and rechecks inputs after the run.
The native child admits only the fixed source-map image and imports no HIA
parser, authoring module or emitter.

## Remaining integration

Inputs are an admitted mappings string, declaration counts and section
context. JSON typing and duplicate-member admission, indexed-section traversal
and overlap checks, embedded source content, declaration rendering, point
lookup, pagination and report identity remain separate owners.
File admission, cancellation, worker/MCP routing and install/restart ownership
are outside this component.

The public route has not been registered or qualified.
`whole_runtime_replaced`, `production_activated` and
`old_stack_removal_qualified` remain false.
