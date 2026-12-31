# Current HIA retirement fence record

This component implements the record-data decisions in the current
`src/mcp/runtime/launch_retirement.py`, Git blob
`cac6226d7b883c1092eea5f595e304f5880d03a5`. It admits both record schemas,
the four exact v2 qualification tuples accepted for existing immutable fences,
original query bindings, fixed claims, timestamps, supplied directory/lock
identities and the complete canonical record bytes.

It returns a private predicate result and decoded JSON arena. Filesystem
observation, lock ownership, fence publication, synchronization and public
runtime routing remain separate owners. The older v1 component and its original
qualification remain unchanged.

## Current and retained records

| Record | Closed field set | Qualification |
| --- | --- | --- |
| `hepta.remote-launch-retirement.v1` | Original 16 fields | Original `old_start_helper_sha256` |
| `hepta.remote-launch-retirement.v2` | 19 fields; four qualification fields replace the old helper field | Current or one of three retained complete tuples |

The four v2 tuples share the exact profile and legacy-helper values. Their
current-helper and closure values must match as a pair. Recognizing each
individual string does not authorize a mixed tuple.

| Tuple | Current helper SHA-256 | Closure SHA-256 |
| --- | --- | --- |
| Current | `62836c4de2095ee9e0a42ff8dd8c21b6547807c6f9bea1bd22ec8b3dc2c535a2` | `ce4abbdb2e18c0678968cd6f77599cc4e0b1503787ea82d40a0c98100ef474f5` |
| Previous | `56faef6410ed49b4a9b96af6ef7617b17627c0f1f7cd1929bce72dfd8706e40e` | `b4101151e5e7a6ddba79cfd8e87746d79cc47c010a0c3b28e06edb46b4adb63e` |
| Retained | `e7553bc03e50bef586c6d21e3a67640312b768f1cda9f6224decdf5ee64ca167` | `b0687ba1388094a5e90977dd5d189d7ce7f4acd765da25aa3effb8358f15b79c` |
| Before diagnostic change | `e7553bc03e50bef586c6d21e3a67640312b768f1cda9f6224decdf5ee64ca167` | `136ec808a18b97a338237b15a7a3c801731f4a7f1214591006332c48f6ffde67` |

These are existing-record semantics, using the original
`_retirement_qualification(..., retained=True)`. New management requests retain
their separate current-tuple requirement in the v2 query component.

The reference order is preserved: non-management query validation, record
schema and closed keys, qualification tuple, record/query binding, claims and
scope, supplied filesystem identities, then canonical bytes. A record with both
a bad tuple and a mismatched job binding returns the qualification error first.

## Private ABI

The source input is read-only. Output and workspace are each exactly 131,072
bytes. Header words are unsigned 64-bit little-endian values.

| Offset | Content |
| --- | --- |
| 0 | Literal bytes `HRLFC002` |
| 8 | Version 2 |
| 16 | Query JSON byte count |
| 24 | Record JSON byte count |
| 32, 40, 48 | Supplied directory device, inode and uid |
| 56, 64, 72 | Supplied lock device, inode and uid |
| 80 | Literal `[` |
| 81 | Complete query JSON |
| 81 + query count | Literal comma |
| 82 + query count | Complete record bytes, including the canonical final newline |
| 82 + query count + record count | Literal `]` |

The complete input is 83 plus both JSON byte counts. Record extent remains
8,192 bytes; the combined JSON array remains at most 65,536 bytes. The original
decoder admits at most 512 nodes and retains depth setting 64. Its depth is
checked before entering each value; an empty container contributes no child
value. The private wrapper array counts toward depth.

The JSON domain contains Unicode scalar values and rejects decoded duplicate
keys in each object. Isolated surrogate values and arbitrary Python objects are
outside this input domain. Supplied filesystem identities are unsigned 64-bit
integers. They are observations supplied by a caller, not file descriptors.

| Return | Decision |
| --- | --- |
| 0 | All current record-data predicates agree |
| 16 | Query is not an object |
| 17 | Original query binding invalid |
| 19 | Record schema or closed field set invalid |
| 20 | Record and query bindings differ |
| 21 | Claims, timestamp or host scope invalid |
| 22 | Supplied filesystem identity invalid |
| 23 | Record bytes are not canonical |
| 24 | Declared v2 profile has an unqualified helper/closure tuple |
| 25 | Qualified helper identity is absent or invalid |
| `0xffffffe0` | Private frame invalid |
| `0xffffffe1` | Output/workspace extent or decoder capacity invalid |
| `0xffffffe2` | Private JSON syntax or Unicode invalid |
| `0xffffffe3` | Retained parser node/depth limit reached |
| `0xffffffe4` | Decoded duplicate key |

The versioned ABI distinguishes current qualification errors from other record
claims. It does not reuse v1's helper-failure return code. Canonical bytes retain
sorted keys, compact separators, ASCII escaping, lowercase Unicode escape
digits, exact integer spelling and one final newline. Boolean/integer and
floating/integer distinctions remain explicit.

## Build and verification

The source contains 47 functions, 1,435 blocks and 5,133 operations. Its module
limits remain 128 functions, 1,536 blocks and 8,192 operations, with the original
per-function and block-parameter limits. The actual build uses the retained B2
fixed-point compiler from the controller-install component report, preserving
10-second compiler CPU, 20-second wall, 3-second cleanup and 1 MiB arenas.

| Artifact | Bytes | SHA-256 |
| --- | --- | --- |
| HIA source | 339,214 | `6bfc2bc95cc33f7b1f72113abec33eca085cbbea1fae369ec892f4040b127ebf` |
| Native image | 440,959 | `c5b0b290671ef8fece89f449bff87ea82052480efac43b6bbfe69c623da029dc` |

The qualifier executes eight unchanged AST functions and sixteen original
constant assignments from the pinned current Python reference. OS interactions
are explicit fixtures. Every native result is compared with an independent VM
over the complete output and workspace buffers. The observer checks the sealed
executable image, read-only source, guarded buffer boundaries and explicit
initial buffer bytes. All selected inputs are checked again at completion.

The completed qualifier made 703 actual native calls and 703 independent-VM
observations, with complete output/workspace agreement. Of these, 671 also
executed the current reference predicates. It made a further 703 calls to the
unadapted native image and compared both complete buffers, preserving Unicode,
escapes, duplicate-key refusal and canonical-byte decisions. All twelve
`-O`, `-OO` and `PYTHONOPTIMIZE` entry controls refused before output.

The first author attempt exposed a u32/u64 comparison mismatch, repaired with
an explicit `widen` while retaining the u32 result. The next complete run exposed
a long-ASCII case exceeding the original 8,000,000-step independent-VM limit.
Only the private decoder ASCII storage loop was changed; strict preflight,
scalar/escape handling and every other decoder function retain their original
semantics. The exact 65,536-byte combined-JSON case then took 5,354,770 VM steps.
The entire 703-case suite passed with the same 8,000,000-step limit.

The unadapted comparison image is a frozen development reference, SHA-256
`369d469ec7572cdcebd942603b41ba9818111102b3755f6d231a00b2e81db0cb`.
Its original build and source are retained in the accompanying execution
evidence rather than published as an alternate product implementation.
Original failed logs remain in that evidence. No compiler/verifier limit or
qualification deadline was increased.

## Reproduce

Use a separate output directory for every build and qualification. The exact
retained author-root inputs, compiler generations, source bytes and report
identities are checked by the scripts before use.

```sh
python3 -I -B build_record.py \
  --hepta /path/to/pinned/author-root \
  --compiler-tools /path/to/retained/compiler-tools \
  --compiler /path/to/retained/B2.image.bin \
  --producer-report /path/to/retained/REPORT.json \
  --producer-report-sha256 cb20c12f2a679d879c0934d0ba6292b75726a0dbbf3c2613fcc7f794817502b0 \
  --reference /path/to/current/src/mcp/runtime/launch_retirement.py \
  --query-pseudo ../public_process_retirement_query_v1/query.pseudo \
  --output /new/record-build

python3 -I -B qualify_record.py \
  --hepta /path/to/pinned/author-root \
  --build /new/record-build/BUILD.json \
  --predecessor-build /path/to/retained/unadapted/BUILD.json \
  --probe /path/to/pinned/continuation_probe_v2.py \
  --output /new/record-qualification
```

The native result belongs to this explicit development compiler and observer
selection. Current cold-package selection, complete filesystem/controller
integration, production qualification and old-stack removal require their
separate complete gates.
