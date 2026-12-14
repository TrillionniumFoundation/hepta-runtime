# Indexed and regular source-map owned HIA stage 1

This image calls the unchanged HIA request/identity and indexed-map components,
owns their temporary buffers, and emits HSIX0001. The separately pinned second
owned HIA image consumes the exact packet, performs query/content/identity
operations, and encodes the report. Both indexed and regular roots work through
this two-image path. Hosts copy bytes and call the fixed three-buffer ABI;
they do not construct semantic rows, hashes, queries or reports.

This is a development component qualification. Public routing, production
installation, whole-runtime replacement and legacy retirement remain false.
Stage 1 preserves component refusal codes and position/context fields; it does
not render all original Rust diagnostic prose. Raw WorkerRequest JSON framing
and a production compiler cold replay are outside this package.

## Fixed implementation

Source: 387855 bytes, SHA-256
c27920162a07fa4a9cbf9fb25600af03d060016a6a3f7d093748f5b12032fab1.
Linked image: 451856 bytes, SHA-256
93556e4ac8805e6b296b84bd41ff7223d2abfd8ee833198c196730d1f409b0bb.

The image has 106 functions, 1345 blocks, 7189 operations and at most 14 block
parameters. Original limits remain 128/1536/8192/16, 256 blocks per function,
and one MiB assembly. All 94 component functions survive whole-function reverse
renaming checks before and after assembly. Three owned resource scopes and nine
scalar helpers coordinate them. The original resource-author implementation
suffix is byte-identical to the qualified regular-stage framework.

COMPONENTS.json pins request source 1d956b17e0cfec4dd762e3e282c1f3be9d545a76947427a8aca8df569b9ad2b9
and indexed source b3b077e8553ef07ce51e9a130e146120a25d6eff3d66dc7ebc6883df8e6862ee.
Only package-local component paths are read; recorded absolute paths are provenance.

Hepta is fixed to 09b54a915d22d268cb8912600b91783923da9c87. The 51 author/build
inputs and 57-file union required for original VM ledger validation are pinned.
The explicit development B3 is 646696 bytes, SHA-256
6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3.
No selected production compiler, identity or guard is changed. The original
selfhost_elf object profile exports f0 with only calloc/free imports.

## Interface and ownership

Entry takes read-only HSRQ0001 mode 1, mutable output and mutable workspace, and
returns a zero-extended u32. Input is bounded by 16 MiB; request validation
bounds raw map text to 8 MiB. Workspace requires at least 256 bytes.

Success returns zero. The 256-byte HSIX0001 header has little-endian u64 words:

| Words | Meaning |
| --- | --- |
| 0..3 | Magic, version 1, exact packet bytes, kind 1 |
| 4..6 | Original position-present, one-based line, column |
| 7 | Zero |
| 8..11 | HSRO offset 256, length 192, SMIX offset 448, exact SMIX extent |
| 12..31 | Zero |

Actual HSRO and complete SMIX bytes follow. No end padding is added. SMIX
retains its root indexed flag, text pools, sorted mappings and section companions.

For n map bytes, d=min(n,16384), m=min(n,200000):

~~~text
SMIX workspace = 1327744 + 3*n + 73728 + 160*d + 128*m + 32768
SMIX output bound = 256 + 160*d + 64*m + n + 32768
HSIX exact length = 448 + actual SMIX extent
~~~

The successful minimal path has six nonempty allocations. Every ordinary error
ends its loans and drops its owners. Only the final full-packet copy writes caller
output. Output suffixes and workspace after byte 256 remain unchanged.

The first observer retains 16 MiB input, 64 MiB output, 32 MiB caller workspace,
256 MiB address-space and ten-second CPU guards. The second has its independently
qualified 64 MiB input profile. No prior observer is edited.

Ordinary refusals leave output untouched. Workspace starts with HSPERR01 then
phase, code, position, field, item, zero, zero; absent fields are u64::MAX.
Return is (phase << 16) | (code & 65535). Phases 1/2/3 preserve request, JSON and
domain refusals; 14 is private transport/invariant/capacity refusal; 15 code 1
is allocation failure, with the lexical allocation site in field.

Private workspace code 1 returns 917505 without writes. Codes 2/3 reject extent/
mode, 4..7 check component invariants, 8 checks the packet bound, 9 checks caller
capacity. Process failures and VM budget stops are incomplete observations.

Request validation preempts original SMIX size code 70 with request code 16.
All other 33 domain codes and all 221 retained JSON family/position cases are
forwarded directly from the actual SMIX header.

## Actual qualification

| Group | New native | Complete paired VM | Budget stops | Original ledgers |
| --- | ---: | ---: | ---: | ---: |
| 40 indexed two-image chains | 80 | 29 | 3 | 32 |
| 29 regular chains plus large intermediate | 60 | 22 | 1 | 23 |
| 438 core, 12 request refusals, 14 private controls | 464 | 400 | 0 | 400 |
| Six allocation faults plus one baseline | 0 | 7 VM-only | 0 | 7 |
| Total | 604 | 451 paired plus 7 resource-only | 4 | 462 |

The paired VM counts above concern the first image; the second image has its own
separate qualification. There are 534 first-image and 70 second-image calls. All 70 final JSON responses
or refusals match retained original Rust observations. New Rust and standalone
upstream calls are zero. The 450 core/request references and 70 report references
are not new Rust executions.

All attempted VMs use unchanged 10,000,000-step /128 MiB limits and original
_Machine.report. There are 79 native-only first-image cases. Budget stops are
sections-256, query-before-response, offset-before-response, and the separate
regular query-before-response-quota. Their budget-stop ledgers are retained. The regular additional-group stop also
retains partial output and workspace; the three indexed-chain stops retain the
original ledger without separate partial-buffer files. These comparisons remain
explicitly incomplete. Allocation fault injection is VM-only; all six failures
preserve output and leave no live owners or loans.

The large case has 6,691,602 map bytes, 200000 mappings and 6 MiB content. Both
images passed its full 19,492,292-byte HSIX packet and original JSON comparison.
Historical high-budget VM claims in the second-image reference are not inherited.
The separate original-indexed strict 398-case supplement is not included above.

## Reproduce

Supply the existing fixed component packages and a fresh external output directory:

~~~sh
python3 -I -B reproduce_stage1_indexed.py \
  --hepta "$HEPTA09" --compiler "$DEVELOPMENT_B3" \
  --indexed-package "$INDEXED_PACKAGE" \
  --regular-stage1-package "$REGULAR_STAGE1_PACKAGE" \
  --regular-report-package "$REGULAR_REPORT_PACKAGE" \
  --indexed-report-package "$INDEXED_REPORT_PACKAGE" \
  --stage2-package "$INDEXED_STAGE2_PACKAGE" --output "$FRESH_OUTPUT"
~~~

The recipe checks all fixed manifests and files, safely extracts bounded regular
archive entries, rebinds core and regular references to their original archives,
authors/builds identical source/object/image, and reruns all three gates. It
retains the fixed second image unchanged, without claiming to rebuild it.
It executes no Rust or standalone upstream components.

The initial manifest used by the actual public run is kept separately from the
final manifest containing later review/reproduction evidence. Fresh-run counts
are separately attributed, not silently added to the original table.
