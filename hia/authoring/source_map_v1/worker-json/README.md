# HIA raw WorkerRequest JSON framing

This component parses raw UTF-8 worker JSON and emits a typed HSRQ0001 request
in HIA. The corpus compares object/sequence forms, required and optional fields,
unknown/duplicate keys, collection enum forms, nested positions, Unicode and
numeric ranges against the unchanged original Rust WorkerRequest type.
Rust does not emit HSRQ: the observer mechanically frames the typed JSON returned
by Rust, then compares every native output byte.

## Implementation and ABI

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| HIA source | 155804 | 4c6083f22052288ad6d70a18ddbf1017d439a0bf73acbe89b60333a5b96764f2 |
| Native image | 178648 | 1e45ed9e57929caa547e01d95cd1d463b8c0005516753fdf59f820877543e923 |

There are 31 functions, 641 blocks and 2825 operations within original compiler
guards. All 17 imported helpers have exact original ASTs; four object/sequence
specializations have inverse AST checks. UTF-8 validation explicitly changes its
input origin from 64 to zero.

Entry: f0(readbuf input, mutbuf output, mutbuf workspace) -> u64.
Input is bounded by 64 MiB; workspace requires 512 + input_bytes.
Success returns zero and writes 128 + expected_identity_utf8_bytes + text_utf8_bytes.
Every nonzero return preserves the complete output. Unused output suffixes are
unchanged. All header words are little-endian u64; expected-identity UTF-8 then
text UTF-8 follow the 128-byte header.

| Word | Meaning |
| --- | --- |
| 0 | Eight-byte magic HSRQ0001 |
| 1, 2 | Version 1, mode 1 |
| 3 | Text byte count |
| 4 | summary 0, sources 1, names 2, mappings 3 |
| 5, 6 | Offset, limit |
| 7, 8 | Expected identity present, UTF-8 length |
| 9, 10, 11 | Generated position present, line, column |
| 12–15 | Zero |

Offset/limit retain u64 and positions retain u32 domains. Absent and present-empty
strings differ. The separate request component owns semantic limits, expected
identity validation and hashing. Full serde error prose and source positions
are not qualified here. No URL or source program executes.

## Executed evidence

| Gate | Native | Complete original-limit VM and ledgers | Actual Rust |
| --- | ---: | ---: | ---: |
| Raw JSON corpus | 311 | 305 | 311 |
| Private capacities | 72 | 72 | 0 |
| Position duplicates and controls | 12 | 12 | 12 |
| Total | **395** | **389** | **323** |

All 389 VM candidates complete at unchanged 10,000,000 steps, 128 MiB and depth
128. Every candidate calls the original Machine.report validator. Complete
buffers match native observations and resources balance. No VM budget stops
occur. Six large cases are native-only: text around 8 MiB, 262144 escaped astral
pairs, and raw inputs at 64 MiB minus one and exactly 64 MiB. They also execute
original Rust. Private capacity controls reuse eight Rust requests; the position
supplement adds nine duplicate refusals and three positive cases.

The separate development observer uses read-only input, sealed executable bytes
and guard pages. Limits are 64-MiB input, 64 MiB + 128 output, 64 MiB + 512 workspace,
768-MiB address space, 8-MiB stack and 10 CPU seconds. Compiler, official VM and
production observer limits are unchanged.

The public recipe actually reauthored identical HIA, rebuilt the same image,
rebuilt the fixed original Rust adapter, passed 23 original tests and repeated
395 native / 389 VM / 323 Rust observations in a fresh directory. Replay is
separate from the authoritative counts and adds no distinct semantic coverage.
Original/fresh input, output, workspace, raw oracle requests/responses and VM
ledger bytes match. Large buffers are stored once; fresh receipts and ledgers
remain separate. See evidence/REPLAY_BINDING.json.gz and
evidence/execution/ARCHIVE.json.gz.

Portable oracle validation fixes 13 original source files, 18 recipe inputs,
the exact test list and both lockfiles. It validates the actual newly built
binary and complete original source prefixes. Source provenance replaces a
path-dependent debug-build receipt pin. Native/VM/Rust loop ASTs, expected-frame
logic, private loops and inverse position specialization are checked in
evidence/QUALIFIER_ADAPTATIONS.json. Both builds use identical oracle recipes.

## Reproduce

Use Hepta 09b54a915d22d268cb8912600b91783923da9c87, explicit development B3
(646696 bytes, SHA-256 6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3)
and original Runtime 8da8ca25a59c186c155d9456ae17bd3836e53dd5.

~~~sh
python3 -I -B reproduce_worker_json.py \
  --hepta /path/to/Hepta09 --compiler /path/to/B3.image.bin \
  --oracle-base /path/to/source_map_v1/oracle \
  --runtime /path/to/original-runtime --cargo /path/to/cargo \
  --cargo-home /path/to/cargo-cache --output /new/empty/output
~~~

Inputs are verified before and after execution. Original oracle build rules
retain Rust 1.95.0 and 110 exact locked dependencies. Oracle binaries and caches
are regenerated. Historical unknown process launches remain unknown in job
records and add no passing observations.

No public route is registered. Production qualification, whole-runtime
replacement and legacy retirement remain false. Source-map semantics, composed
HIA execution and installed lifecycle integration have separate qualifications.
