# Regular source-map native HIA orchestration

This component owns the regular source-map semantic pipeline in HIA. Its single
owned ELF entry calls the preserved request, admission v4, mappings, content, and
query implementations, allocates their temporary buffers, computes identities
through the HIA request implementation, and produces an HSRP0001 packet. Passing
that exact packet to the separately qualified regular HIA report encoder produces
the retained original Rust JSON bytes.

This is a development component qualification. Public route registration,
production installation, whole-runtime replacement, old-stack retirement, and a
fresh production compiler cold replay remain false. Indexed maps receive an
explicit handoff refusal in this regular component. The host observers transport
bytes and check observations; they are not a replacement public runtime.

## Fixed source and build inputs

The semantic component sources are included under `components/` and pinned by
`COMPONENTS.v4.json`. Admission v4 is the qualified successor published in Runtime
commit `37a4ca6aa1af90c6f1d2b4927941d4da0a0d717a`; its source is 184787 bytes,
SHA-256 `c5d713396ca7f1bdeccbe23589e102a20a89d014e7a0aca6a35f85f8164553e9`.
The other four sources retain their original identities.

Every original component function and instruction is retained. The author only
renames global function identifiers and call references, then verifies the full
reverse transformation both before and after assembly. There are 82 imported
component functions and 26 coordinator/resource-helper functions.

Hepta is fixed to commit
`09b54a915d22d268cb8912600b91783923da9c87`. `HEPTA_INPUTS.json` pins the 51
author/build inputs. `HEPTA_LEDGER_INPUTS.json` pins the union of those inputs and
six additional official files required by the original VM execution-ledger
validator: 57 files in total. Nothing relies on a later Hepta main or an unmerged
Runtime authoring helper.

The compiler is the explicitly selected development B3, 646696 bytes, SHA-256
`6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`.
The original budgets are unchanged: 128 functions, 1536 blocks, 8192 operations,
16 block parameters, and a 1 MiB compiler input. The resulting program has
108 functions, 1414 blocks, 7452 operations, and at most 14 block parameters.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| HIA source | 410010 | `9d662cd3c4783cf2a3a252b24c831453c87e535df1a761875a7e00c4ab2b3886` |
| ELF object | 488264 | `00cf916fb0a9682723e3393c9ad1c1e54d5c4602fca5b6e6d59b50cad130f921` |
| Linked application | 496912 | `6241bf3249c2e75138ae0664f45d695fde840371d35d3bcc423c8918ddf58fe6` |

The unchanged owned-ELF object inspector admits only export `f0` and imports
`calloc` and `free`. The ordinary linker invocation uses
`-shared -z defs -z noexecstack -z relro -z now --build-id=none`.
The exact linker binary SHA-256 is
`54faa28157794020d1eca7766cfc2264953cb7015d99859434c9366e8c1df543`.
The reproducible recipe checks that identity and requires byte-identical object
and linked output; it does not assume every linker or libc development setup
produces identical ELF bytes.

The owned application observer has SHA-256
`03d6360adecde088d4bfb267bd9f98ba9c466dfc58c7b50cebf43803b9257b75`.
Its separate original-owned-case qualification is published at Runtime commit
`28446fb5818fa4bf0d4fc47f69dd31950c6721d6`, under
`hia/authoring/source_map_v1/owned-application-observer`. That gate actually
compared three original VM cases, three original child executions, and three
application-observer executions. Those are dependency observations and are not
counted again here.

## Entry and output contracts

The entry has three borrowed buffers:
`(readbuf request, mutbuf output, mutbuf workspace) -> u32`.
It consumes the unchanged HSRQ0001 request frame in mode 1. The frame carries the
actual map text, optional expected identity, collection, page parameters, and
optional typed generated position. The coordinator accepts a private wire size
up to 16 MiB; the original request component enforces its 8 MiB map-text limit.

The caller supplies at least 256 bytes of workspace. Success returns zero.
The exact output extent is HSRP0001 word 2. Output bytes after that extent and
workspace bytes after byte 255 remain untouched. An admitted packet can be up to
64 MiB. The original declaration, 200000-mapping, and one-million-embedded-line
budgets are enforced by the preserved components, not by host calculations.

The 256-byte packet header consists of 32 little-endian u64 words:

| Words | Meaning |
| --- | --- |
| 0–3 | HSRP0001 magic, version 1, exact byte extent, regular kind 0 |
| 4–6 | Position-present, generated line 1, generated column |
| 7 | Zero |
| 8–9 | Actual request HSRO offset and 192-byte extent |
| 10–11 | Actual admission SMADOUT1 offset and extent |
| 12–13 | Actual sorted SMAPOUT1 offset and extent |
| 14–15 | Actual SMQOUT01 offset and extent, or both zero |
| 16–17 | Descriptor-table offset and source count |
| 18–31 | Zero |

The descriptor table starts at byte 256 when sources exist. Each 32-byte source
descriptor contains an HSMI offset/extent and an HSRO content-identity offset/192.
Absent content has four zero words. Present empty content has real frames.
Payload offsets are aligned to eight bytes. The coordinator does not deduplicate
content: two equal source contents may have separate equal payloads. Qualification
compares the actual component bytes and final original JSON while allowing that
transport-layout difference from the older carrier's shared payloads.

HIA constructs every component input frame, performs all calls, manages offsets,
and copies the actual component results. Each content index uses prior count
zero and query disabled; admission already enforces the aggregate embedded-line
budget. Content hashes come from actual HIA request-mode-1 calls. No host computes
semantic rows, content indexes, or identities.

## Refusal and ownership behavior

All ordinary nonzero returns leave the entire caller output unchanged. The
coordinator writes the first 64 workspace bytes as HSPERR01 followed by seven
u64 values: phase, original code, position, field, item, zero, zero. The return
value is `(phase << 16) | (code & 65535)`. Unavailable diagnostic values are
`u64::MAX`. Workspace shorter than 256 bytes is left untouched and returns
917505.

| Phase | Meaning |
| ---: | --- |
| 1 | Original request refusal |
| 2 | Original admission JSON refusal |
| 3 | Original declaration refusal |
| 4 | Indexed-map handoff outside this regular component |
| 5 | Original mappings refusal |
| 6 | Unexpected query refusal; coincidence overflow is retained for stage 2 |
| 7 | Content-index refusal |
| 8 | Content-identity refusal |
| 14 | Private framing, capacity, or internal consistency refusal |
| 15 | Allocation failure; field identifies the lexical allocation site within its scope |

JSON code, position, field, and item are copied from the actual SMADOUT1 header.
Mapping code and position are copied from the actual SMAPOUT1 header, including
nonzero byte offsets. Error text rendering for a public MCP route remains a
separate integration task; this component preserves private phase diagnostics.

The six lexical resource scopes are pipeline, admission, mappings, query, packet,
and one source's content. Every ordinary exit ends local loans before dropping
their owners. The only write to caller output is the final complete packet copy,
after every content call and packet-length consistency check succeeds.

The original report encoder retains the refusal order: selected-collection
offset, more than 256 coincident query mappings, then the 1 MiB JSON response
quota. Stage 1 forwards the actual coincidence-refusal query frame so that this
order remains intact. The report's private 32-byte HSRJ0001 header is excluded
from its 1 MiB JSON quota.

## Executed qualification

The final source/image above were used for both completed gates.

| Gate | Actual native calls | Complete native/VM comparisons | Other original VM observations | Retained Rust references |
| --- | ---: | ---: | ---: | ---: |
| 29 full pipeline fixtures | 58: 29 stage 1, 29 report | 22 stage-1 cases | 1 recorded step-budget stop | 29 |
| Refusal and private-boundary gate | 63 | 61 | 20 allocation-failure cases and 1 successful resource baseline | 49 |
| Total | 121 | 83 | 22 | 78 |

There are 105 checks through the unchanged original `_Machine.report` ledger
validator: 104 completed invocations and one recorded budget stop. The 20
allocation-failure cases use the original VM's `allocation_fail_at` mechanism
at every nonempty allocation of a query-and-content pipeline. All return with
zero live owners, zero live loans, matching allocations/frees, and untouched
output. Native allocator fault injection was not performed.

The full pipeline gate covers nullable declarations, absent versus empty content,
escaped strings, UTF-16 boundaries, explicit unmapped segments, cross-line query
floor, coincident mappings, page continuation, source/name counts of 16384, exact
8 MiB input, and JSON response sizes of 1 MiB minus one, exactly 1 MiB, and plus
one. Every carried semantic component payload matches the retained actual native
observation. Every successful final JSON body matches retained serialized Rust
bytes; all five report refusal cases retain the original refusal family/order.

The refusal gate carries 48 original request/JSON/declaration/mapping refusals,
one indexed handoff, and 14 private controls including exact minimal success
capacities. Its four mappings cases compare byte offsets 7, 5, 0, and 1 directly
against the retained SMAP output bytes. The seven admission-v4 trailing-comma
successor cases are included. Both 8 MiB-plus-one request controls run natively.

### Explicit VM coverage limits

No VM budget was increased. Six large pipeline fixtures and the two
8 MiB-plus-one request controls are native-only. The
`query-before-response-quota` pipeline reaches the original 10000000-step limit;
its original ledger records `budget_exceeded` at step 10000001, including the
still-live resources at that stop. This is not counted as a completed VM or as a
successful cleanup observation. The native execution completes and its packet
and report refusal match the retained original observations.

No Rust or standalone upstream component is executed by these two gates.
Previously qualified original references remain references, not new calls.
Historical unsuccessful qualification attempts and their scripts are retained
separately; they are not relabeled as final-source passes.

## Reproduction

Use an isolated output directory on x86-64 Linux, the fixed development B3,
the official Hepta commit above, and the regular report package from Runtime
commit `28446fb5818fa4bf0d4fc47f69dd31950c6721d6`.

```sh
python3 -I -B reproduce_stage1.py \
  --hepta /path/to/Hepta-at-09b54a915d22d268cb8912600b91783923da9c87 \
  --compiler /path/to/development-B3.image.bin \
  --report-package /path/to/hepta-runtime/hia/authoring/source_map_v1/report \
  --output /path/to/fresh-stage1-reproduction
```

The recipe verifies this complete package and the exact regular report manifest,
checks compiler/linker identities, bounds archive extraction to fresh regular
files, rebuilds the exact HIA source/object/image, and reruns both final gates.
It does not execute Rust, rerun the upstream standalone components, change a
selected production compiler, or register a route. Its fresh execution counts
are recorded separately from the original gates.

The regular report dependency manifest is 7285 bytes, SHA-256
`acb37fbf209ff27d06c3766d775d9bc3d5ddc56860ddbdc51220028841c0dfed`.
Its existing fixture archives are reused rather than duplicated in this package.
The reduced refusal fixture archive retains selected actual component buffers
and original observation records, together with identities of their full source
archives.
