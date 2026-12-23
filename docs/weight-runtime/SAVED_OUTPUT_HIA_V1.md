# Saved-output HIA checker and owned-buffer transaction v1

This module preserves the exercised v412 HIA program and makes its contract
discoverable. It provides a separately staged, single-invocation **host bridge
candidate**. Adding these files does not register a buffer execution profile,
install that bridge or activate production behavior.

The native sub-capability is precise: check finite saved outputs, produce a
located necessary-condition failure witness, and perform original-copy,
candidate-A apply and whole-buffer restore in exclusive memory. It does not
discover weight defects, evaluate a model, establish NDU value or authorize
adoption.

## Implementation boundaries

| Component | Responsibility |
|---|---|
| `weight_saved_output_describe` | Rust MCP metadata route: versioned ABI, source identity, limits and optional exact HIA text. No file I/O, native invocation or image loading. |
| `src/mcp/weight_saved_output/w3a_saved_output_transaction_v1.hepta` | Exact 35,464-byte v412 HIA source. It decides the saved-output predicate and performs the buffer stores. |
| `ABI.v1.json` | Machine-readable layout, outcome meanings and remaining obligations. |
| `qualification/weight_saved_output_v1/bridge_once.py` | Python standard-library host code: file binding, one original observer process, original streams and complete result checks. It is not HIA semantics or a scheduler. |
| `native_observer.py` | Exact historical hosted loader. Allocates three owned buffers with guards, checks complete address disjointness, calls the fixed image, and saves all before/after bytes. |
| `qualified_v412.image.bin` | Exact historical 28,475-byte flat x86-64 image. No compiler or linker is invoked by the bridge. |
| `reference.py`, `verify_buffers.py` | Unchanged independent integer reference and structural decoder. Every native output/workspace byte and exact status must agree with the reference. |

The HIA source SHA-256 is
`9f0488e204838c4703f738a7e79068cc834faf82b76e116a194d09ae058f9799`;
image `92d0a1cff44b0e1e03b7f023c7311b9c19276f807d4de9fc279531b315ae5f74`;
observer `30631a94ca7b951d61bb9993172e63efe85b47bab5394f35473a51b3ebd225d8`.
The public `contract.py` projects only the original constants consumed by the
unchanged reference. Private model, label, capture and candidate identities are
not included. No opcode or compiler source is changed.

## Relation to existing Runtime APIs

The source baseline is Runtime main
`58276e693e59e8a33491575ba4d755852b62f822`.

* `weight_artifact_patch` and `weight_artifact_restore` are Rust file artifact
  operations. They create immutable candidate/restored files and validate
  recorded reverse patches. They do not invoke this HIA kernel.
* The twelve catalogued `hia_*` tools retain their current schemas. Their
  configured scalar routes do not accept three owned byte buffers. The Typed
  workspace route is compile-only and explicitly excludes evaluate, adopt and
  rollback. This proposal does not widen those contracts.
* `hia_rollback` selects a retained program generation for future calls. It
  does not establish that an already completed memory or file action was undone.
* Existing Runtime `process_start/status/read/wait/cancel` interfaces can own a
  separately reviewed bridge qualification. The Python result still needs the
  original normal job result and complete artifact readback. It cannot
  authenticate its own Runtime owner.

The proposed discovery tool is Runtime-only and has read-only, idempotent,
closed-world annotations. It does not require a Python weight-model worker.
Its response is bounded by 128 KiB and the normal server maximum. It accepts
only `include_kernel_source`, not caller-selected paths, images or execution
requests. Its metadata explicitly reports execution unavailable and current
host qualification unestablished; it performs no installed-host probe.

## Packet, ownership and numerical contract

The raw call is
`(source_ptr, source_len, output_ptr, output_len, workspace_ptr, workspace_len) -> zero_extended_u32`.
The historical image uses Linux x86-64 SysV. The exact payload lengths are
28,800, 30,220 and 9,988 bytes. Each allocation has 64 guard bytes on each side;
the output allocation is **30,348** bytes. The host must establish real ownership
and disjoint complete address intervals. The raw kernel cannot detect forged
pointer aliases itself.

Only candidate bytes `[6912,9984)` may differ from the original 9,988-byte image:
the 768 F32 A words. The B word and all other bytes remain protected. A canonical
saved norm observation is recorded, not recomputed. A false sufficient
norm-gate flag is not proof of mathematical budget violation.

Fit records are ordered original rows 0–31, with seven PRICE logits per arm
and a shared original target. Guard records are ordered original rows 32–71,
with seven PRICE logits, seven raw PRICE probabilities and two ACT logits per
arm. No ACT target is interpreted. Both original seven-BOOL masks plus zero
padding are carried. Only all-valid masks are supported; they must come from
the original capture, not from a logit sentinel or newly assumed ones.

Fit argmax uses integer finite-F32 order and strict `>` updates: first maximum,
signed zeros equal, subnormals preserved. Raw guard comparison remains bitwise;
a signed-zero bit change fails preservation. Every consumed exponent-255 word
is rejected before any store, including all NaN signs/payloads and infinities.
This does not simulate model floating-point reductions or activations.

The unchanged detailed layout and rejection priorities are in
[`SAVED_OUTPUT_HIA_ABI_V1.md`](SAVED_OUTPUT_HIA_ABI_V1.md), with a machine-readable
counterpart in [`ABI.v1.json`](../../src/mcp/weight_saved_output/ABI.v1.json).

## Outcomes and adoption boundary

| Outcome | Memory action | Meaning |
|---|---|---|
| Located input rejection | No output/workspace store | Length, image, header, row, mask, target or nonfinite check failed. Exact first code must agree with the independent reference. |
| Status 8 | Copy original, apply candidate A, restore all 9,988 original bytes; record three complete work snapshots | A native saved-output necessary condition failed. Final snapshot and actual workspace must both equal original. Whether the candidate was non-noop is reported separately. |
| Status 14 | Write the final 128-byte witness only; workspace and old output prefix unchanged | Necessary subset passed; **full quality remains UNKNOWN**. No candidate is retained. |
| Missing, abnormal, timed-out or inconsistent return | Operation completion unknown | Preserve streams and partial files; do not claim restoration, retry automatically or adopt. |

The two necessary conditions are strict fit32 correct-count gain and exact
guard40×3 raw preservation. Their success does not establish cross entropy,
effective-matrix norm, source/label custody, NDU or production ownership. The
HIA entry never passes policy value 3 into the old transaction's retain branch.
Every accepted public outcome retains `full_quality_established=false`,
`automatic_adoption=false` and `production_parameter_writes=0`.

## Host bridge contract

The caller provides complete request and bundle SHA-256 identities. `BUNDLE.json`
binds every implementation byte loaded by the bridge. The reference's local
contract comes from freshly checked source bytes, not a cached
`sys.modules['contract']`. The observer is copied into a new private event and
executed once in a fresh `-I -S -B` child; it is never imported into the parent.

The private owned job directory contains `REQUEST.json`, `packet.bin`,
`PACKET_CUSTODY.json` and `HOST_CONTEXT.json`. The request must explicitly have
`execute=true`. Examples and prepared templates remain false. `event/` must not
exist. Writes are create-only beneath it; no checkpoint, old event, slot or
artifact registry is opened for writing.

Custody binds complete packet/adapter hashes and records declared upstream
output, label and mask receipt hashes. It is byte identity, not independent
authentication of those external records. The original v412 packet builder's
full capture joins are one suitable upstream source and are not replaced by a
Boolean in this bridge.

The operator binds a fresh exact interpreter and bounded system-file allowlist.
All declared files are hashed before/after with current physical identities;
all actual observer mappings must match those observations. This is not proof
of a complete Python import closure and does not inherit an old host epoch.
Both limitations are explicit in the result.

The bridge narrows the inherited permitted CPU set to one member. Parent ceilings are 120
CPU seconds, 768 MiB address space, 8 MiB stack, 16 MiB per file and 64 file
descriptors; existing lower soft/hard limits are never widened. A limit too low
for the unchanged child is refused before launch. Actual before/after limits
are recorded. The unchanged observer has 10 CPU seconds, 256 MiB address space,
8 MiB stack and 32 descriptors, with a 20-second wall timeout. It stays in the
Runtime job's process group/cgroup. No new session, queue or retry is created.

Acceptance requires normal complete stdout, no stderr, exact source/image/
observer pins, all six allocation files and guards, disjoint full addresses,
the exact reference status and every expected output/workspace byte, snapshot
and witness binding, plus all source/input/context postchecks. Attempts,
spawned children, normal process returns, reported native returns, verified
records and accepted postchecked records remain distinct. Runtime whole-job
cost is authoritative; `COST_FINAL.json` names its own narrower cutoff.

## Evidence reused; verification still required

The original v412 event completed one compilation and 52 native cases: 48
synthetic and four real saved-output records. Its partition was 12 restores,
33 invalid-input rejections and seven subset-pass/full-quality-unknown cases,
with zero adoption. The independent saved-record audit completed 205,885 checks.
These historical events were not repeated for this module.

That evidence does not qualify this new host adapter, current Runtime build,
current provider, or a different system context. The candidate supplies three
Rust unit tests, one router metadata test, ten host boundary tests and a
two-packet synthetic bridge protocol. All are source-only in this proposal.
The two future native smoke calls cover one unknown outcome and one visibly
changed apply/full-restore outcome with the old image, zero new compilation,
zero models and zero adoption. They do not repeat all 52 historical cases.

Next, the owner must run the pinned Runtime format/build/check/lint/test gates
on the designated dev host, bind a fresh permitted host context, and retain
complete normal job receipts and buffers for those two bridge calls. A future
MCP execution route would need a separately reviewed administrator-selected
three-buffer profile, admission, receipt limits and cancellation contract.
It must not silently reuse scalar, Typed workspace or slot authority. Even
that route would remain a necessary checker, not a full quality/NDU gate.
