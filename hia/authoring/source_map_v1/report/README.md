# Native HIA regular source-map report JSON encoder

This component implements the regular-map report rendering behavior of
`src/mcp/rea_source_map_parser.rs` at Runtime
`8da8ca25a59c186c155d9456ae17bd3836e53dd5`. It consumes actual native outputs
from the request identity, JSON admission, mappings, content index and query
components. HIA owns frame checks, page selection, content-position lookup,
decimal formatting, JSON escaping, response measurement and final writes.

## Qualified behavior and scope

The retained authoritative gates passed **175 report-image calls**, including
**169 complete native/Core-VM output and workspace comparisons**,
**29 unchanged original Rust report/error references**, and **146 private ABI
controls**. The five upstream components supplied 175 recorded native calls
(53 base observations and 122 extended observations). There was one additional
original Rust call solely to calibrate the exact response-size test input.

The three original report errors are preserved: an offset outside its selected
collection precedes a query with more than 256 coincident mappings, which
precedes the 1 MiB response-size refusal. All errors leave the whole caller
output unchanged. JSON payloads of 1,048,575 and 1,048,576 bytes succeed;
1,048,577 bytes refuses the complete report. The 32-byte private response
header is excluded from the original JSON quota.

Other retained controls cover absent versus empty content, nullable and empty
source names, all JSON control-byte escapes, quotes/backslashes, non-ASCII and
non-BMP strings, CRLF/CR/LF/U+2028/U+2029 indexes, positions inside surrogate
pairs and at line ends, missing/outside content, all four collections,
continuation/end pages, all query statuses, coincident records, 16,384 source
and name declarations, bounded u32 coordinates, an exact 8 MiB original map,
identical shared content payloads, malformed component frames, short buffers,
and an actual exact 64 MiB transport packet.

The program is HIA v9: **35 functions, 519 blocks, 3,416 operations**.
Its 2,994-byte fixed JSON text pool is initialized by HIA. User string escaping
comes from official Hepta `generate_hia_json_canonical.py`
`append_string` and `hex_digit`; only the source buffer view is redirected.
The author checks a reverse AST equality proof for this adaptation.
No foreign JSON library, content hash routine, mapping decoder, filesystem
operation or network operation runs inside the report image.

This is an explicitly **regular-map** component. It accepts successful
SMADOUT1 regular admission with zero source/name prefixes. It does not register
an MCP route, read files, dispatch workers, install a runtime, flatten indexed
maps, or supply the complete HIA orchestration. The carrier scripts retained
under `evidence` are test-input framing and provenance, and are not a native
runtime implementation. Production, whole-runtime replacement and old-stack
retirement flags remain false.

## Artifact identities and fixed dependencies

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| HIA source | 188,395 | `1e1f0221d2f7ddee2787604f4d82a52e83a99d283ece1a0399cd2e1fb3c2ae9f` |
| Native x86-64 image | 215,076 | `521458240b4d08de4dd5c9a5fab8dc437b550e04b021bc22d073aed426ad84e7` |
| Explicit development B3 | 646,696 | `6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3` |
| Official JSON author | 8,877 | `484b193542dbd06f1b11253ad12716dae9ef0426f6e9de97f9eb12a50a8fa7e2` |
| Original Rust parser | 17,915 | `201ac0637581eddad3a34af444279ce73febf5dad1d29cad28ae92d556cc8cef` |

Hepta is fixed at `09b54a915d22d268cb8912600b91783923da9c87`.
HEPTA_INPUTS.json pins all 50 consumed or explicitly checked authoring, VM,
build and native-child files. The author and build scripts verify this
manifest and every file before use. This is not a claim about current
Hepta main or a replacement of its selected production compiler.

The original compiler guards and 8,192-op budget are unchanged. The dedicated
application observer has a 64 MiB input, 1 MiB + 32 output and 8,192-byte
workspace bound, with the existing 256 MiB address-space / 10-second CPU
guards, sealed read/execute image and inaccessible boundary pages.
These application bounds do not alter the compiler profile.

## Private input ABI

All numeric words are little-endian u64. Entry has the borrowed
`(readbuf, mutbuf, mutbuf) -> u32` ABI. HSRP0001 has 256 bytes:

| Byte offset | Field |
| ---: | --- |
| 0 / 8 / 16 / 24 | HSRP0001 / version 1 / exact packet bytes / kind 0 |
| 32 / 40 / 48 / 56 | Position-present / one-based line / column / zero |
| 64 / 72 | Actual request HSRO0001 offset / 192 bytes |
| 80 / 88 | Actual SMADOUT1 offset / exact bytes |
| 96 / 104 | Actual sorted SMAPOUT1 offset / exact bytes |
| 112 / 120 | Actual SMQOUT01 offset / bytes, or both zero |
| 128 / 136 | Content descriptor table offset / source count |
| 144..248 | Fourteen reserved zero words |

Every payload offset is 8-byte aligned and within the at-most-64-MiB packet.
Position-absent packets have line, column and query offset/size all zero.
An empty source table has descriptor offset zero.

Each source has a 32-byte descriptor: HSMI0001 offset and extent, followed by
HSRO0001(content) offset and extent 192. Absent content has four zeros.
Present empty content has real payloads. HSMI is computed with prior lines
zero and query disabled. Multiple descriptors may refer to the exact same
immutable content payload bytes. Its index counts and UTF-16 lengths are
checked against SMADOUT1. The content identity frame's byte count is checked
against the admitted content length.

Mapping rows retain the six-u64 SMAPOUT1 shape and original stable order.
Query rows must equal the selected consecutive mapping rows exactly. Regular
maps use empty section pointers and each declaration's table index as its
local index. The pool and all referenced strings retain the actual admission
bytes. These are private framing and consistency checks, not cryptographic
authentication of arbitrary caller-supplied component records. The encoder
checks alignment, bounds and cross-component values; it does not reject every
overlap between payload regions. The recorded carrier constructs separate
regions except for byte-identical shared content payloads. The encoder also
does not recompute HSRO content hashes: their origin is proved by the retained
actual upstream native observations and byte-identical transport checks.

## Private output ABI and errors

On return zero, output begins with 32 bytes:
HSRJ0001, version 1, exact JSON payload byte count, reserved zero.
The compact UTF-8 JSON immediately follows, with remaining output bytes
untouched. Output keys and strings were compared directly against retained
original Rust serialization bytes, without re-encoding expected objects.

| Return | Meaning |
| ---: | --- |
| 0 | Complete JSON report |
| 16 | Original offset exceeds selected collection |
| 17 | Original query has more than 256 coincident mappings |
| 18 | Original JSON response exceeds 1 MiB |
| 224 | Private output or workspace capacity insufficient |
| 225 | Private framing or cross-component invariant invalid |

The entire report is measured before the first output write.
The workspace minimum is 8,192 bytes. Source bytes stay read-only.

## Reproduction and retained evidence

A complete Hepta checkout at the fixed commit and the explicit B3 image
above are the only external implementation inputs required to reproduce the
encoder and its recorded differential gate:

```sh
python3 -I -B reproduce_report.py --hepta HEPTA_09 --compiler B3.image.bin --output NEW_OUTPUT
```

The output directory must be new. Allow at least 256 MiB of free workspace
storage. The command verifies the publication files, extracts only regular
workspace-confined fixture files under a bounded expansion, authors and
compiles the HIA source, checks exact source/image identity, and reruns both
native/Core-VM qualification groups.

This reproduction uses retained **actual native component packets** and
retained **actual original Rust bytes**. It does not rerun Rust or the upstream
component calls, and its receipt states that distinction. The underlying
175 upstream component observations and their original inputs, outputs,
workspaces and child receipts are retained separately for inspection.
The two original carrier scripts retain their exact historical paths as
provenance; they are not prerequisites for the command above.

The independent VM is the unmodified official
`hepta.hia_program_runtime._Machine`. It compares all output and workspace
bytes for 169 cases. The remaining six large data controls use the native
image and the original-reference or private-boundary expectation; they are
not counted as full VM observations.

The local host-storage failure while writing the last private 64 MiB test
input is retained in ATTEMPTS.json. That attempt did not reach native launch
for the final case and is not counted as a completed gate. The complete
authoritative gates run on the recorded remote jobs and preserve their
original receipt bytes. No failed or unknown observation is promoted.
