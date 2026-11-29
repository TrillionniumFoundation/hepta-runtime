# Fixed AVText derived Runtime profile

This change adds the closed research profile `avtext_lookup_text_flow_fold19008_v1`
to `rea_model_session_weight`. It accepts only the fixed 126-tensor lookup parent
(813,139 finite F32 words) and its fixed 72-by-12 text cohort. The caller supplies
the tokens and an exact update radius, never tensor names, offsets or deltas.

## Compiled operation

For each of six layers and each of 96 output rows, the existing flow coefficient
becomes `RN32(F64(flow) - F64(active))`, the active coefficient becomes positive
zero, and the output bias becomes `RN32(F64(bias) + sum_g F64(active_g))`, with
the sum accumulated in group order 0 through 15. This is the already fixed
12-tensor, 19,008-word derivation. The changed graph places a conditional
zero-shift next-survival query in the former active slot. Its new read column
is zero, so this operation does not establish additional predictive ability.

The transformation uses the local identity active + flow = 1 in exact arithmetic.
F32 mass drift and rounding remain measurable. The Runtime acceptance bounds are
fixed maximum absolute differences of 0.0002 for the 72-by-96 preprojection and
0.00002 for the 72-by-256 embedding. These are stricter than the earlier worker's
fold bounds (0.002 and 0.0005); they are observations on the same already-seen
text cohort, not held-out quality, AV alignment or a global reachability proof.

## Authority, state and storage

The four operations are `avtext_derived_compile`, `avtext_derived_prepare`,
`avtext_derived_roundtrip` and `avtext_derived_recover`. Compile and prepare both
perform the same pure source-bound derivation and return the deterministic plan
commitment with no model forward or artifact publication. Their preparation cost
must be added to the separate roundtrip preparation cost. The original generic
1024-element editor, two-tensor sender profile and late-quote profile are unchanged.

A separate compact manifest holds all 19,008 before/after pairs in 304,128 hex
characters and stays below the existing 512 KiB manifest cap. Its 12 tensor
addresses are implicit in the closed compiler. Exact F32 norm feasibility uses
the existing 576-bit accumulator through a separate exact-count entry: one F32
difference has magnitude below 2^278 in 2^-149 units; 19,008 < 2^15 gives a
squared sum below 2^571 in 2^-298 units. This grants no generic write authority.

The candidate and its inverse use the existing retained effect owner, private
store lock, artifact quota and atomic directory publication. The complete
function capsule binds model bytes, tensor-word digest, graph, explicit request
route, fixed reset at step zero, tokens and evaluator source. Runtime execution
also binds the actual executable SHA. There is no live-state capture, production
route activation, incumbent pointer change or optimizer step.

## Bounded lifecycle

One original 60-second same-boot attempt allows three nonrefundable phases, at
most one full text forward and 20 seconds per phase: parent, candidate, restored.
The original boot clock and nondecreasing wall window are sealed into the saved
attempt. A charged partial phase cannot be replayed or refunded. Before dispatch,
authority and both original clocks are checked again; the conservative absolute
Instant deadline, original wall interval and kernel CLOCK_BOOTTIME deadline are
checked synchronously at kernel entry after worker queueing and model-byte
validation. The BOOTTIME deadline is the earlier of the original attempt and
phase limits and includes system suspend. A finite kernel already started is
awaited even after cancellation.
This is a cooperative deadline, not an OS hard real-time termination guarantee.

The candidate is always inverted, whether retention passes or fails. Recovery
uses only the retained candidate and the saved exact inverse; it does not reopen
the workspace parent or recompile. An expired window, reboot, source/executable
drift or revoked authority cannot grant new evaluation work. A permitted first
recovery may run only an uncharged restored phase in the original window. Repeated
roundtrip/recovery calls cannot run another forward.

Complete observations are retained in bounded 256 KiB phase files. MCP responses
contain summaries, identities and hashes rather than three large output arrays.
Final records keep the result and its checksum in a single immutable envelope;
replay also compares the original phase ledger and function evidence with the
currently verified retained artifacts. A checksum is corruption detection, not
a signature against an owner able to rewrite all private evidence.

## Verification status at initial source publication

Local work is limited to source inspection, rustfmt parsing, exact byte conversion
and independent dyadic arithmetic. New source tests cover fixed scope, foreign
headers, offsets, nonfinite payloads, exact norm boundaries, wire shape, expired
dispatch and changed final evidence. They must pass GitHub CI in both feature
configurations. No local Runtime build is claimed: the documented dev host was
unavailable, and the explicitly approved alternative is the existing full GitHub
CI gate. No gate or model limit is relaxed.

After CI, the new exact Runtime executable still requires actual MCP admission,
prepare/roundtrip, source-deleted recovery, idempotence and fresh-process crash
qualification against the private exact parent and tokens. The earlier standalone
worker qualification is supporting numerical evidence only. Those execution gates
remain pending until their own source-bound receipts exist.
