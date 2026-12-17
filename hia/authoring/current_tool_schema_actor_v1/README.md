# Private HIA current-schema continuation

This component moves selection of the seven current Runtime schema kernels,
their buffer-capacity calculation, and the three-kernel verification conjunction
into HIA. It receives a fixed tool role, an input/output direction and the
original JSON bytes. Every invoked kernel sees the same retained bytes.

The actor has no filesystem collection, command, SSH, process, service,
installation or public-tool operation. The development transport maps a
published integer selector to one frozen native image. It does not select a
schema from JSON or compute the acceptance conjunction. Python remains the
producer, guarded observation transport and independent reference.

## Fixed children

| Selector | Kernel | Role and direction |
|---:|---|---|
| 1 | input_io | Input roles 1–5 |
| 2 | input_control | Input roles 6–11 |
| 3 | response | Output roles other than 7 and 8 |
| 4 | emit | Output role 8 |
| 5 | verify_base | First output check for role 7 |
| 6 | verify_typed | Second output check for role 7 |
| 7 | verify_legacy | Third output check for role 7 |

Roles 1–11 are hia_describe, hia_artifact, hia_read, hia_context, hia_inspect,
hia_candidate, hia_verify, hia_emit, hia_evaluate, hia_adopt and hia_rollback,
in that order. Direction 1 means input; direction 2 means output.

The fixed catalog SHA256 is
`ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29`.
All seven source/image pairs are fixed to the v10a programs in
`current_tool_schema_v1`, published at
`db7b808322ba979e4233be7da03d8cefbcc58a86`.
Their development build is 18,414 bytes, SHA256
`de1b598e972eac3d34efe3cd484e7e12043a0337d355eaa7642c05bbfe1dba38`.
Each invocation includes the selected source SHA256 and native image SHA256
as 32-byte binary values, plus the exact role/catalog workspace initializer.
The caller must use this fixed identity binding.

A kernel return of zero is acceptance; one is its schema refusal. For role 7
output, all three kernels run, in order, even if an earlier one returns one.
The actor accepts only when all three return zero. A return outside zero/one
ends as unclassified, retaining the exact code and the child's 128-byte output
prefix. An earlier schema refusal cannot convert that private outcome into a
complete schema result.

## JSON and capacity ownership

The actor copies admitted JSON once into its workspace at offset 512. An
invocation publishes an offset and length into that retained region. The
transport copies that exact span to the fixed child. Later continuation steps
do not rewrite it. This keeps large JSON out of the small actor publication
buffer and makes the three verify inputs byte identical.

The HIA capacity scanner uses the v10a conservative lexical rule: count opening
string quotes and non-whitespace bytes outside strings, respecting quote and
escape state; cap the result at 262,144 and use a minimum of one. This is a
reservation bound. The fixed child still performs all JSON syntax, duplicate
key, Unicode, depth and schema checks.

For JSON length n, the duplicate-key bound is the smaller of this lexical count
and floor(n/4)+1. Starting at two slots, the actor doubles until the slot count
is at least twice that bound. Child output capacity is max(8192, slots*8);
workspace capacity is max(131072, 2*n+16384). These are the exact v4 caller
rules, now evaluated in HIA.

The existing observer limits remain 1 MiB of child output and 16 MiB of child
workspace. A plan exceeding either limit produces unclassified kind 6,
reason 2, before changing actor workspace or reserving sequences. It reports
both required capacities and invokes no child. This does not establish
whether the original JSON would pass or fail a schema.

The private input bound remains 8 MiB. That protocol ceiling is distinct from
the finite inputs actually observed. This component does not qualify every
input size, the full serde_json deserializer, original error messages, installed
routing or any production caller.

## Request frame

The entry accepts separate read-only input, mutable output and mutable
workspace views. It returns a 32-bit value. All words are unsigned little-endian
64-bit values. The request is exactly 96 bytes plus its declared payload.

| Offset | Start: command 1 | Delivery: command 2 |
|---:|---|---|
| 0 | Eight bytes HCSAQ001 | Same |
| 8 | 1 | 2 |
| 16 | Tool role 1–11 | Published child selector 1–7 |
| 24 | Direction 1 or 2 | Published positive child sequence |
| 32 | Zero | Exact unsigned 32-bit child return value |
| 40–80 | Six zero reserved words | Same |
| 88 | Exact JSON byte length | 128 |
| 96 | Original JSON bytes | Exact first 128 bytes of child output |

The delivery prefix is a fixed transport copy, not a host-generated schema
result. All actual children receive at least 8192 output bytes, so this fixed
prefix is available even for an early private refusal. For an accepted input
kernel, its existing offset-120 canonical serialized size is admitted only up
to 524,288 bytes and is preserved in the actor result. Other directions and
refusals do not publish a canonical size.

With output of at least 64 bytes and a complete existing workspace view,
malformed requests, wrong selectors/sequences, invalid state and altered
duplicate responses return 0xffffffff without mutation. Output below 64 bytes
returns 0xfffffffe without mutation. A well-framed delivery workspace below 512 bytes
returns 0xfffffffd without mutation. Growth publications preserve workspace.

## Publication frame

Every publication starts with HCSAR001. The native return is 64; the complete
publication extent is 64 plus the word at offset 56. Bytes after that extent
remain unchanged.

| Offset | Meaning |
|---:|---|
| 0 | Eight bytes HCSAR001 |
| 8 | Kind |
| 16 | Pending or final child sequence |
| 24 | Pending or final child selector |
| 32 | Child output capacity, caller growth requirement, or unclassified reason |
| 40 | Child workspace capacity; required child output for reason 2 |
| 48 | Final child return; required child workspace for reason 2 |
| 56 | Following payload byte count |

Kinds are 2 for invocation, 0 for full acceptance, 1 for complete kernel schema
refusal, 4 for caller workspace growth, 5 for caller output growth, and 6 for
unclassified. Caller growth has zero sequence/selector/payload and reports the
exact required capacity at offset 32.

An invocation is 264 bytes in total. Its payload describes the workspace JSON
span at offsets 64/72, zero-based child index at 80, total child count at 88,
and fixed delivered-prefix size 128 at 96. Offsets 104–127 are zero.
Offsets 128–199 contain the child's 72-byte initial workspace prefix: role,
then the 64 ASCII bytes of the fixed catalog hash. Source and image SHA256
bytes occupy offsets 200–231 and 232–263 respectively.

An admitted transaction's terminal publication is 352 bytes. Its payload
contains role at 64, direction at 72, planned child count at 80, completed count
at 88, refusal bit mask at 96, accepted input serialized size at 104, retained
JSON length at 112, and reserved sequence high-water mark at 120. Three
32-byte records at 128 contain selector, sequence, code and measured size;
unused records are zero. Offsets 224–351 preserve the exact last delivered
child-output prefix. Unclassified reason 1 means a child returned outside
zero/one. Pre-admission observer-capacity reason 2 has no payload or sequence.

## Reservation and replay

The initial actor workspace requirement is 512+n bytes. The 512-byte header
contains the continuation state, the latest reply prefix and three bounded
child records. Existing bytes after the declared JSON region remain unchanged.

Before changing workspace, start reserves either one sequence or all three
verify sequences. It checks the entire reservation against 0xfffeffff.
A legal completed owner with high-water mark MAXIMUM-3 can run all final three
verify calls. A high-water mark MAXIMUM-2 cannot start that three-child
transaction and is rejected before mutation. A one-child transaction may use
the final sequence. There is no wraparound.

If a child returns a private outcome early, the unused reserved sequences are
not reused. Starting again on a completed owner begins after its reserved
high-water mark. Starting on an active owner is rejected.

A delivery is checked completely, including required publication capacity,
before its reply is committed. Output growth therefore does not consume the
pending response. The exact most recent committed delivery may be replayed
while the next child is pending or after completion; it reproduces the current
invocation or terminal publication without changing workspace or sequence.
Older responses and changed copies are rejected. A new transaction clears the
old reply cache while keeping the high-water mark.

The contract requires the caller to preserve the retained workspace bytes and
deliver results from the fixed children. The actor does not authenticate an
arbitrarily modified workspace or a fabricated child response. Source/image
bindings and framing checks are not a cryptographic response authenticator.

## Development evidence

The current actor source is 80,614 bytes, SHA256
`a4797cc5e45abe6732ba7fdd63cb23af969c5d28842397032c550959941fcaa0`.
The B3-produced image is 119,839 bytes, SHA256
`f5ae75fd2cecff551f1da4f9fe604d7d64f395350b91d15a275b8aef629e22d0`.
Its compiler is the fixed 646,696-byte development B3 image, SHA256
`6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`.

The complete run passed **3,263 real native calls and 3,263 fresh independent VM
full-buffer comparisons**. All 914 original rows completed, including 908 direct
schema comparisons, four separately classified strict-JSON guards and two
original deserializer refusals compared only for refusal. All 68 original
role-7 output chains called base, typed and legacy on byte-identical JSON.
There were 138 private protocol/control records and 12 actual optimized-Python
entry refusals.

| Native member | Actual calls |
|---|---:|
| Continuation actor | 2,203 |
| input_io | 191 |
| input_control | 254 |
| response | 321 |
| emit | 90 |
| verify_base | 68 |
| verify_typed | 68 |
| verify_legacy | 68 |

The authoritative process state was succeeded with exit code zero, complete
durable output, confirmed terminal publication and empty stderr. The native
qualification took 692.358 seconds. Build metadata remains build-only; the
separate application report establishes the stated executed scope. The largest
observed actor input was 524,407 bytes including its frame, and the largest
observed child JSON was 524,311 bytes. The 8 MiB protocol ceiling is not a claim
of exhaustive execution across that range. The qualification driver uses a fresh
IndependentMachine and the unchanged guarded native observer for every actor
and child call. It compares return value, entire output, entire workspace and
unchanged input. Byte-restored continuations run in separate native processes;
one physical allocation is not claimed.

Private controls cover all eleven roles and both directions, all eight
three-verify boolean combinations, private returns at each stage, reservation
boundaries, exact replay, stale responses, canonical-size bounds, owner growth,
nonzero buffers and untouched tails. Synthetic child responses qualify the
private continuation protocol only; they do not count as original schema
equivalence. Ten real fixed-child lexical examples additionally reach the
object-schema refusal.

The original 914-row Rust output is fixed and reused byte for byte, without
rerunning its oracle. The actor produced 104 acceptances, 806 kernel refusals
and four unclassified results. Of the 806 refusals, two correspond to an
original deserializer refusal rather than a direct schema-stage comparison. Direct original schema comparisons exclude four strict
JSON guards and two original deserializer refusals. The private decoder rejects
two duplicate-key inputs accepted by serde_json; these remain explicitly
unclassified at this boundary. The two out-of-range-number rows agree only on
refusal, not on the original parser phase or diagnostic.

Producer/helper, selected VM modules, source/image files and receipts are
captured and checked again. Full transitive module identity and complete
in-memory module provenance remain unsealed. Python -O and -OO are explicitly
refused by the development entry points.

## Reproduction and scope

Use the exact source and image identities in SOURCE_INPUTS.json, fresh output
directories, isolated Python with -I -B, and the existing guarded observer.
build.py requires --runtime (the Runtime hia directory), --hepta, --compiler,
--helper-owner, --children-build and --output. qualify.py requires --hepta,
--actor-build, --children-build, --core-qualification, --requests, --original,
--original-receipt, --probe and --output. --max-cases 0 selects all 914 fixed
rows; a positive limit is explicitly reported as a smaller observation.

Read the preceding core package's compressed corpus and reports using their
recorded expanded identities. This actor does not duplicate those inputs.

Public route registration, installed/default qualification, complete original
deserialization, native error-text bridging, production activation, complete
Runtime replacement and old-stack removal remain false.

## Complete receipt

`receipts/native-original-equivalence.json.gz` contains the unchanged full
4,888,195-byte report, SHA256
`5b9e9d4edfda2ee3d2987a6e658c9e305a2b92009a956f9a4e6fba06f5f7d699`.
The gzip is 663,076 bytes, SHA256
`78ee431286d9423778608ac521612674ab915c643d8bb6a0cdda3f224818f8fe`.
Its timestamp is zero and filename empty. The small qualification summary
records both identities, exact counts and all open qualifications. Full
process requests, immutable bootstrap source, complete output and authoritative
terminal records are retained in execution-history.json. Temporary SSH readback
failures did not cause a restart or a second qualification run.

Verify before decoding:

```python
import gzip
import hashlib
import json
from pathlib import Path

summary = json.loads(Path("receipts/qualification-summary.json").read_bytes())
record = summary["full_report"]
packed = Path(record["path"]).read_bytes()
assert len(packed) == record["bytes"]
assert hashlib.sha256(packed).hexdigest() == record["sha256"]
raw = gzip.decompress(packed)
assert len(raw) == record["uncompressed"]["bytes"]
assert hashlib.sha256(raw).hexdigest() == record["uncompressed"]["sha256"]
assert json.loads(raw)["native_calls"] == 3263
```

The frozen receipts contain the observed absolute paths. Reproducing this exact
candidate requires its retained inputs and identities. A changed producer,
receipt, compiler, child identity or observation environment is a distinct
candidate; the current result does not automatically qualify it.
