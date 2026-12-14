# Native HIA embedded-source content index

This component implements the UTF-16 line indexing and position lookup in
`src/mcp/rea_source_map_content.rs` at Runtime
`8da8ca25a59c186c155d9456ae17bd3836e53dd5`. It accepts an immutable UTF-8 byte
buffer, counts UTF-16 code units, builds a line table, updates the aggregate
line budget and optionally resolves one line/column query.

The generated HIA owns every decode, newline decision, quota check, table
write and query calculation. Its native entry has no host callback. Source
authoring and qualification use the explicitly fixed Hepta commit
`09b54a915d22d268cb8912600b91783923da9c87`.

## Verified result

| Observation | Result |
| --- | ---: |
| Actual native HIA calls | 288 |
| Original unchanged Rust reference requests | 261 |
| Complete native/Hepta-VM output and workspace comparisons | 287 |
| Private invalid-frame, encoding and capacity controls | 27 |
| Original source-map/content tests preserved by the oracle recipe | 23 |

The final qualification used the freshly rebuilt original oracle and the
official Hepta `hia_program_runtime._Machine` source interpreter. It preserved
the input buffer, compared complete output buffers, compared complete workspace
buffers in the 287 VM cases, checked returned status through the full native
return register, and verified guarded buffer boundaries and a sealed executable
image. The 8 MiB positive text boundary was compared with the actual original
Rust implementation and native image; it was not run through the Python VM.

Cases include empty text, trailing empty lines, CRLF/CR/LF/U+2028/U+2029,
supplementary Unicode scalars, positions inside surrogate pairs, inclusive
line-end positions, disabled queries, aggregate-budget boundaries, 80 seeded
random strings, malformed UTF-8 and private ABI refusals.

Aggregate budget boundaries are tested using a supplied prior count. A complete
1,000,000-line table needs 16,000,064 output bytes (64 header bytes plus 16 bytes
per line). The retained observer allows at most 1 MiB of output, so that complete
materialization remains unverified; the budget controls do not establish it.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Generated HIA | 21,453 | `927b7c7608866162bff3bc29bd37f6ec9d8ffcddb3593666bd5056ffb7785fbf` |
| Native image | 30,189 | `899d917a929b5629fe82010cab0ca36d538416fcd5c6dd9a4334c22bac21c088` |
| Explicit development compiler | 646,696 | `6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3` |

There are four HIA functions, 79 blocks and 341 operations. The portable author
uses the Hepta Builder plus a local translation of the supported little-endian
word-store instruction. Re-authoring produced byte-identical HIA. The final
native image is unchanged from the earlier independently interpreted run.

## Behavior

UTF-8 decoding rejects overlong forms, invalid continuation bytes, surrogate
scalars, truncated scalars and values beyond U+10FFFF. BMP scalars occupy one
UTF-16 unit; supplementary scalars occupy two. U+0085 is an ordinary character.

CRLF consumes two UTF-16 units as a single newline. CR, LF, U+2028 and U+2029 each
end a line. Empty input has one line, and text ending with a newline retains the
final empty line. Each table row contains its absolute UTF-16 start offset and
its content length, excluding the newline.

Queries use zero-based lines and UTF-16 columns. A column equal to the line
length is valid. A column inside a surrogate pair is also valid, matching the
original code-unit semantics. An out-of-range query returns an absent offset.
The global indexed-line count must remain at most 1,000,000.

The implementation validates the complete input and required output capacity
before publishing a table. On every refusal the complete output buffer remains
unchanged. Workspace is private scratch state and is checked against the
independent VM's exact bytes in the bounded cases.

## ABI

The entry type is `(readbuf, mutbuf, mutbuf) -> u32`. All numeric fields are
little-endian u64. The input has a 64-byte header followed by the exact UTF-8
text bytes, bounded at 8 MiB.

| Byte offset | Input field |
| ---: | --- |
| 0 | ASCII `HSMC0001` |
| 8 | Version 1 |
| 16 | Exact UTF-8 text byte length |
| 24 | Previously indexed lines |
| 32 | Query line, zero-based u32 range |
| 40 | Query column, UTF-16 u32 range |
| 48 | Query enabled: 0 or 1 |
| 56 | Reserved zero |

The successful output header is 64 bytes:

| Byte offset | Output field |
| ---: | --- |
| 0 | ASCII `HSMI0001` |
| 8 | Version 1 |
| 16 | Line count |
| 24 | Total UTF-16 units, including newlines |
| 32 | New aggregate indexed-line count |
| 40 | Query enabled |
| 48 | Query offset present |
| 56 | Absolute query offset, or u64 maximum when absent |

Rows follow as `(start_utf16, length_utf16)` pairs, 16 bytes per line.
Output needs `64 + 16 * line_count` bytes; workspace needs at least 64 bytes.

| Return code | Meaning |
| ---: | --- |
| 0 | Success |
| 16 | Invalid prior line budget |
| 17 | Aggregate line limit exceeded |
| 18 | Invalid UTF-8 |
| 19 | UTF-16 counter overflow |
| 224 | Insufficient output or workspace capacity |
| 225 | Invalid private request frame |

The overflow guard is explicit, though an 8 MiB admitted text cannot reach
32-bit UTF-16 offset overflow. Invalid UTF-8 is a private byte-ABI control because
the original Rust function receives an already valid string.

## Reproduction

Use a checkout of the fixed Hepta commit and the explicitly identified B3
development compiler. `WORK` is a new, writable working directory. Output
subdirectories must not already exist.

```sh
git -C HEPTA rev-parse HEAD
# Required: 09b54a915d22d268cb8912600b91783923da9c87
python3 -I -B ../oracle/build_oracle.py --runtime RUNTIME --cargo CARGO --toolchain 1.95.0 --output WORK/oracle
python3 -I -B author_content.py --hepta HEPTA --output WORK/generated
python3 -I -B build_content.py --hepta HEPTA --compiler B3.image.bin --source WORK/generated/source_map_content_v1.hepta --output WORK/native
python3 -I -B qualify_content.py --hepta HEPTA --source WORK/generated/source_map_content_v1.hepta --build WORK/native/BUILD.json --oracle WORK/oracle/frozen/hia-source-map-oracle --oracle-build-manifest WORK/oracle/BUILD.json --oracle-package ../oracle --probe application_probe.py --output WORK/qualification
```

`RUNTIME` must provide the original source set in `../oracle/source-pins.json`.
The oracle recipe requires an existing offline Cargo registry cache and Rust
1.95.0. The native observer requires x86-64 Linux and executable-memory support
under the host's normal policy.

`reference-build/BUILD.json` and `qualification/RESULT.json` retain original
execution provenance. Reproduction uses the newly generated build receipt,
whose image path points at the fresh output directory. The case archive retains
all input, output, workspace and child receipt bytes. The original Rust results
are retained separately in gzip.

## Integration state

The input is already-admitted embedded source text. JSON source-map admission,
section traversal, declarations, report identity, file ownership, cancellation,
worker routing and public MCP exposure remain separate integration work.
The explicit compiler is a development compiler; this gate does not perform
fresh compiler cold replay or qualify the installed runtime compiler.

Public-route registration and qualification, production activation,
whole-runtime replacement and old-stack removal remain false.

## Fixed-dependency reconstruction

The retained original build receipt includes one additional test-source inventory
entry in its helper contract. The official fixed-commit helper was subsequently
used to rebuild this component with all original guards and limits unchanged.
The resulting image is byte-identical to the qualified image.
See ../fixed-dependency-rebuild/BUILD.json and its pinned helper inventory;
HEPTA_INPUTS.json distinguishes the original build observation from the verified
author/VM inputs and the later fixed-dependency build.
