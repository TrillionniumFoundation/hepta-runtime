# Raw WorkerRequest JSON through three fixed HIA images

This package records 70 actual requests through the frozen WorkerRequest JSON
framer, the owned indexed admission stage, and the owned indexed report stage.
Each stage executes compiled HIA. The host copies the complete bytes emitted by
one image into the next image. It does not construct mappings, section paths,
content line indexes, hashes, query results, or successful report JSON.

The qualified corpus contains 40 indexed requests, 29 regular-map requests, and
one request whose actual HSIX packet is **19,492,292 bytes**. Regular requests
start from their original WorkerRequest JSON and pass through the same indexed
decoder; the host does not translate old regular packets into indexed packets.

## Actual observations

The initial gate made **210 native calls and 70 fresh original Rust calls**.
All 59 successful report bodies match the original Rust serialization byte for
byte. The remaining 11 cases preserve the original report refusal category and
its priority: selected offset, more than 256 coincident mappings, or response
size. HIA returns a structured private error for these refusals. It does **not**
emit the complete original Rust error prose.

The portable replay runs the same 70 retained raw requests through the same
three native images again. It makes 210 native calls and compares complete
output and workspace buffers with the initial gate. It uses the 70 retained
original Rust responses and makes **zero additional Rust calls**. This is a
reproduction of the same corpus, not another 70 distinct test cases.

Each VM attempt uses the unchanged official limits: **10,000,000 steps,
128 MiB heap, call depth 128**, negative external-owner identities, and the
original official resource-report method. The initial gate and portable replay
each record the following results separately:

| Image | Native calls | Complete native/VM comparisons | Original ledger observations | Size-selected native-only calls | Step-limit stops |
| --- | ---: | ---: | ---: | ---: | ---: |
| JSON framer | 70 | 55 | 55 | 15 | 0 |
| Owned indexed admission | 70 | 51 | 57 | 13 | 6 |
| Owned indexed report | 70 | 56 | 57 | 13 | 1 |
| Total | 210 | 162 | 169 | 41 | 7 |

All three VMs complete for 50 requests. The remaining requests still execute all
three native images. VM selection is bounded by the actual input sizes: 64 KiB
for the framer and first owned image, and 128 KiB input plus 64 KiB successful
report for the second owned image. The replay uses the exact retained selection.

The six admission-image budget stops are `indexed-sections-256`,
`indexed-names-16384`, `indexed-query-before-response`,
`indexed-offset-before-response`, `regular-extended-name-count-16384`, and
`regular-extended-query-before-response-quota`. The report-image stop is
`indexed-query-256`. Each reaches the original step-budget exception at
10,000,001 steps. Its original ledger and partial buffers are retained and its
execution is excluded from the complete-comparison count. No fuel, heap, call
depth, image, source, or compiler guard was increased to complete these cases.

## Confirmed entry-domain gap

This corpus does not qualify an all-domain WorkerRequest replacement. A separate
four-case native audit demonstrates a real boundary mismatch between the frozen
components:

| Actual HSRQ bytes and request | Original Rust result | Frozen entry observation |
| --- | --- | --- |
| 16,777,216 bytes, oversized expected identity | Identity must be a complete lowercase SHA-256 | First image reaches request validation and returns phase 1 / code 20 |
| 16,777,217 bytes, oversized expected identity | Same identity refusal | Standard observer refuses before entering the first image |
| 16,777,345 bytes, text above 16 MiB | Source map exceeds 8 MiB | Standard observer refuses before entering the first image |
| 16,777,217 bytes, oversized expected identity and limit 0 | Pagination requires limit 1..=256 and offset <=200000 | Standard observer refuses before entering the first image |

The framer accepts all four well-typed raw JSON requests within its 64 MiB input
profile. The standard first-stage observer and the first HIA image both impose
an inclusive 16 MiB HSRQ limit. For the three larger frames, the already-frozen
64 MiB observer from the second-stage package was also used **only as a separate
diagnostic observer** for the unchanged first-stage image. The HIA image itself
then returns private phase 14 / code 2 before the original request-semantic
refusal. This does not repair or widen the production or compiler boundary.

This audit adds four actual original Rust calls, eight native calls, and three
standard-observer refusals before native entry. It has no VM calls and remains
separate from the 70-request qualification and replay. Its status is
`OBSERVED_COVERAGE_GAP`, not whole-entry parity. Inputs, native bytes, both observer
receipts, and the actual original Rust responses are retained.

## Frozen inputs and execution boundary

All HIA authoring and VM inputs are pinned to official Hepta
`09b54a915d22d268cb8912600b91783923da9c87`. The 57-file closure is recorded in
`HEPTA_LEDGER_INPUTS.json` and checked before and after replay. The original
component builds used the development B3 compiler image with SHA-256
`6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`.
This package does not claim compatibility with arbitrary current Hepta main.

| Component | HIA source SHA-256 | Native image SHA-256 |
| --- | --- | --- |
| WorkerRequest JSON framer | `4c6083f22052288ad6d70a18ddbf1017d439a0bf73acbe89b60333a5b96764f2` | `1e45ed9e57929caa547e01d95cd1d463b8c0005516753fdf59f820877543e923` |
| Owned indexed admission | `c27920162a07fa4a9cbf9fb25600af03d060016a6a3f7d093748f5b12032fab1` | `93556e4ac8805e6b296b84bd41ff7223d2abfd8ee833198c196730d1f409b0bb` |
| Owned indexed report | `ec5d59a69f122d19bd74c8067d0b707a82502db72d56c3f0fcb3a8f6a2564e34` | `9588fe8913176b90647878f3cc93f101f677a1fa3dadb431298820939a36097b` |

The two owned images retain their qualified closed ELF allocation boundary with
`calloc` and `free` as their only undefined symbols. Native observers use sealed
image bytes, read-only source mappings, inaccessible boundary pages, and fresh
isolated child processes. They do not import compiler modules or grant compiler
or production-loader qualification. The framer uses its existing flat-image
development observer. These are explicit application observation profiles.

Original Rust references come from fixed Runtime
`8da8ca25a59c186c155d9456ae17bd3836e53dd5`, using the original parser and content
functions, the unchanged 23 original tests, and the checked 110 locked dependency
subset. The oracle's verified build identity and input evidence are retained in
the initial qualification. The host JSON-encodes fixture requests and reads
oracle envelopes as test observations; all successful report bytes being tested
come from the actual Rust serializer or actual HIA output.

No default route is registered. No old runtime or old encoder is removed by this
package. Successful report equivalence for this corpus, strict VM completion
where observed, and the separately documented coverage gap do not qualify
whole-runtime replacement.

## Portable replay

Provide the exact official Hepta checkout or the verified 57-file closure, and
the three component publication directories. The directories may live anywhere;
absolute paths recorded in historical receipts are not used as replay inputs.

```sh
python3 -I -B /path/to/three-stage-package/replay_three_stage.py \
  --hepta /path/to/Hepta-at-09b54a9 \
  --framer-package /path/to/source_map_v1/worker-json \
  --stage1-package /path/to/stage1-indexed-publication \
  --stage2-package /path/to/source_map_v1/stage2_indexed \
  --output /path/to/new-empty-output
```

The framer package must contain `source/source_map_worker_json_v1.hepta`,
`native/source-map-worker-json.image.bin`, and `application_probe.py`. Each owned
package must contain `source_map_stage1_indexed_v1.hepta` or
`source_map_stage2_indexed_v1.hepta`, its corresponding `native/*.so`, and
`owned_application_probe.py`. `COMPONENTS.json` pins their complete identities.
The qualified original build manifests are retained in this package.

The recipe verifies pinned inputs, safely extracts only the declared regular
archive members, executes all three fixed images, checks actual byte transport,
and compares every returned output and workspace byte. It invokes the original
VM report method for every attempted VM execution and requires identical ledger
bytes and identical budget partial buffers. It does not compile the images or
re-run Rust. Use the individual component recipes to rebuild those exact images;
this package then checks their fixed identities. Allow approximately one GiB of
working disk space for extracted references and new observations.

`history/qualify_three_stage_initial.py` and
`history/audit_entry_boundary_initial.py` preserve the exact initial observers,
including their historical environment paths. They are provenance records, not
the portable replay entry point. The boundary audit is not silently included in
the replay's 70-case PASS count.

## Evidence organization

`MANIFEST.json` pins every published file. `REPLAY_INPUTS.json` pins the immutable
replay recipe, component identities, build receipts, original result, and case
archive. `evidence/ARCHIVES.json` enumerates all 1,782 initial case files in the
three-part gzip archive: raw WorkerRequest JSON, original oracle inputs and
responses, every native input/output/workspace and receipt, all 169 original VM
ledgers, and all seven budget partial buffers.

`evidence/replay.json` and its separate archive record the portable execution.
Its complete native buffers were compared to the initial archive; the package
stores the new requests, native receipts, VM ledgers, and budget partial buffers
without duplicating unchanged large native buffers. `evidence/boundary.json` and
its separate archive retain the four-case entry gap. `evidence/process-jobs.json`
records the authoritative durable-job terminal receipts. These distinct records
must not be combined into a claim of broader input coverage or complete VM
execution at the stopped cases.
