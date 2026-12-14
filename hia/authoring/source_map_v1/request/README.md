# HIA source-map request validation and identity

This component implements the typed request checks and digest prelude from
hepta-runtime **8da8ca25a59c186c155d9456ae17bd3836e53dd5** in executable HIA.
Mode 0 applies the original scalar validation. Mode 1 also computes the map
SHA-256 and profile-bound analysis SHA-256, and checks an optional expected
analysis identity. The native image has no Rust, Python, host-hash, file, network,
or JavaScript callback.

The component is not yet connected to the public source-map route. JSON request
deserialization, map declaration decoding, indexed-map traversal, report JSON,
descriptor-bound file admission, cancellation, isolated worker dispatch, and
installed-runtime qualification remain separate integration work. In particular,
a successful prelude can describe text that is not a valid source map. All
production, public routing, whole-runtime replacement and old-stack removal
qualification flags remain false.

## Observed result

| Observation | Result |
|---|---:|
| Native calls | 310 |
| Complete native / independent official HIA VM output and workspace comparisons | 306 |
| Requests evaluated by unchanged original Rust functions | 273 |
| Additional private framing / buffer / UTF-8 controls | 37 |
| Original prelude error kinds exercised | 7 |
| Original Rust source-map tests in the fresh oracle build | 23 passed, none failed or ignored |
| Dependencies pinned to the original Cargo.lock | 110 |

The four large cases ran in native code and original Rust without the VM.
The exact 8 MiB UTF-8 input passed validation and both hash comparisons under the
unchanged 10-second observer CPU bound. One execution took 512,244,270 ns;
this is a single guarded observation, not a throughput benchmark. The 8 MiB + 1
cases returned the original size error before conflicting scalar errors.
This boundary qualifies request hashing, not full JSON map admission.

The corpus covers all four collections, limits and offsets at their original
bounds, one-based query validation and u32 coordinate limits, every digest byte
position, invalid and old-profile identities, SHA padding boundaries, Unicode,
embedded NUL, seeded random UTF-8, and explicit error precedence. Every refusal
leaves the complete caller output buffer unchanged. Successful mode 0 leaves
the output tail unchanged. Every observed input stayed read-only.

## Source and compiler identities

| Input or product | Bytes | SHA-256 |
|---|---:|---|
| Executable HIA source | 65,653 | 1d956b17e0cfec4dd762e3e282c1f3be9d545a76947427a8aca8df569b9ad2b9 |
| Native x86-64 image | 67,296 | 849528ea757d0b161d6776c48ba10d8adb0bec571ad11ffcef58928c3da56c01 |
| Explicit development B3 compiler | 646,696 | 6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3 |
| Official SHA authoring owner | 8,998 | f35639e95c4aaeacb7f7bf9532c962eca9c90f957c763e4f8f5da2cca0463393 |

The module contains 13 functions, 173 blocks and 1,286 operations. Its fixed Hepta
dependency is **09b54a915d22d268cb8912600b91783923da9c87**. The build used the
official helper bytes at that commit, including the original guarded compiler
child. It does not establish compatibility with a different Hepta main or grant
a fresh cold compiler qualification.

The SHA implementation is composed from that commit's
tools/generate_hia_sha256.py with checked-word memory and its existing helper
inlining. The composition changes five message-length reads, one message-byte
read, one padding call/signature, and the digest destination. SHA constants,
schedule, rounds, padding algebra and byte order stay in HIA. The first virtual
message is the exact map byte slice; the second is:

    UTF8("hepta.source-map-declarations.v2") || 0x00 || ASCII(lowercase_map_sha256)

The first digest and second digest are retained in private workspace until all
preconditions pass. Explicit u32-to-u64 widening is applied only at the two
internal SHA return-value comparisons.

## Private ABI

Entry is (readbuf input, mutbuf output, mutbuf workspace) -> u32.
All header words are little-endian u64. Buffers must be disjoint under the
existing borrowed-buffer ownership contract. Workspace requires at least 2,048
bytes. Validation output needs 64 bytes; identity output needs 192 bytes.

The 128-byte input header is:

| Byte offset | Field |
|---:|---|
| 0 | ASCII HSRQ0001 |
| 8 | Version 1 |
| 16 | Mode: 0 validation; 1 validation and identities |
| 24 | Map UTF-8 byte length |
| 32 | Collection: 0 summary, 1 sources, 2 names, 3 mappings |
| 40 | Offset |
| 48 | Limit |
| 56 | Expected analysis identity present: 0 or 1 |
| 64 | Expected identity UTF-8 byte length |
| 72 | Generated position present: 0 or 1 |
| 80 | Generated one-based line, u32 domain |
| 88 | Generated column, u32 domain |
| 96, 104, 112, 120 | Reserved zero |

Expected identity bytes follow the header, then exact map bytes. Absent identity
requires length zero. Absent position requires zero coordinates. Both strings
must contain valid UTF-8, including at their shared boundary. Structural failures
are private-frame refusals. The private frame admits at most 64 MiB; the original
request text limit remains exactly 8 MiB.

The 64-byte success header contains ASCII HSRO0001, version, mode, map byte
length, collection, offset, limit, and position-present. In mode 1, bytes 64..127
contain the 64-character map digest and bytes 128..191 contain the analysis
digest. Remaining output bytes retain their initial values.

| Status | Meaning in original order |
|---:|---|
| 0 | Success |
| 16 | Map text exceeds 8 MiB |
| 17 | Limit outside 1..256 or offset above 200000 |
| 18 | Continuation without expected analysis identity |
| 19 | Summary with a nonzero offset |
| 20 | Expected identity is not complete lowercase SHA-256 |
| 21 | Query line is zero |
| 22 | Validly shaped expected identity differs from actual analysis identity |
| 224 | Private output/workspace capacity |
| 225 | Private frame or invalid UTF-8 |
| 226 | Unreachable internal SHA refusal under admitted component inputs |

Mode 0 does not compare an otherwise well-formed identity, matching the original
validate_request function. Mode 1 compares it before any map JSON parsing, as
the original report prelude does.

## Reproduction

Use an unchanged checkout of the exact Hepta dependency and a runtime checkout
containing the original pinned Rust files. All output directories must be new.
The shared original oracle recipe is the sibling oracle directory. Its manifest
is pinned; this package supplies only the visible request bridge and a preparer,
so it does not duplicate the shared recipe or embed a compiled Rust oracle.

    python3 -I -B build_request_oracle.py \
      --oracle-base ../oracle --runtime /path/to/original-runtime \
      --cargo /path/to/cargo --output /path/to/request-reference

    python3 -I -B author_request.py \
      --hepta /path/to/Hepta09 --output /path/to/request-authored

    python3 -I -B build_request.py \
      --hepta /path/to/Hepta09 --compiler /path/to/pinned-B3.image.bin \
      --source /path/to/request-authored/source_map_request_v1.hepta \
      --output /path/to/request-native

    python3 -I -B qualify_request.py \
      --hepta /path/to/Hepta09 \
      --source /path/to/request-authored/source_map_request_v1.hepta \
      --build /path/to/request-native/BUILD.json \
      --oracle /path/to/request-reference/oracle-build/frozen/hia-source-map-oracle \
      --oracle-build-manifest /path/to/request-reference/oracle-build/BUILD.json \
      --oracle-package /path/to/request-reference/oracle-package \
      --probe application_probe.py --output /path/to/request-qualification

The portable preparer reproduced all 18 actual oracle-recipe files byte for byte.
The oracle build retains unchanged original source prefixes, tests and the exact
110-dependency lock subset. It appends a visible observation bridge only.

Python is used for authoring, the independent VM, the guarded test observer and
development evidence. These are not production runtime fallbacks. The observer
retains its 16 MiB input, 1 MiB output/workspace, 256 MiB address-space, 10-second
CPU, read-only input, sealed executable image and inaccessible boundary-page
limits. The earlier authoring type mismatch and its explicit widening correction
remain recorded in ATTEMPTS.json; no failed attempt is relabeled as successful.
