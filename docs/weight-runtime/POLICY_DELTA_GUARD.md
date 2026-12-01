# Native full-policy F64 qualification

`weight_policy_semantic_roundtrip` adds the separate
`hepta.joint-renewal.full-policy-delta-guard.v1` profile. The earlier Belief-only
profile remains available. This profile accepts a complete proposed 85/48/4
network and qualifies the resulting policy, including changed STOP and
continuation decisions. It does not require every changed action to have a
nonnegative one-step advantage against the original policy.

The input carries the original and proposed complete checkpoint JSON, a lossless
F64 overlay of the original network, exact source and implementation identities,
1 to 128 public schedules, an exact binary64 update radius and explicit cost and
value thresholds. It accepts no supplied state graph, hidden vector, policy
scores, terminal labels, action mask or claimed PASS certificate. All 4324
parameter words participate in the exact integer squared-displacement check.
Every other checkpoint field is protected by canonical parsed-JSON equality;
the immutable overlay embeds the complete original JSON bytes and their digest.

## Internal construction and declared law

The native engine independently executes both actual networks on each complete
causal State. Public features, mass and endpoint bank must agree word for word;
candidate body and head outputs are recomputed from candidate parameters. The
enumeration uses all State fields, including charge and elapsed words and ordered
history. It never substitutes the engine's teacher Markov representatives.

Every legal continuation and every positive native completion branch is included,
up to 20000 States per schedule and 131072 in the cohort. The shared cooperative
30-second deadline covers preparation and numerical comparison; expiration or a
coverage cap refuses qualification. This is not a process hard-kill guarantee.

The value function is a specified finite weighted DAG. Each branch mass is the
exact real interpretation of the native binary64 result. Each fee is the exact
interpretation of the represented `successor.charges - state.charges` word.
Fees remain inside each weighted branch:

\[
 Q^\pi(s,a)=\sum_j p_{saj}\bigl(V^\pi(s_j)-c_{saj}\bigr).
\]

Masses are nonnegative and are not renormalized. A tolerated floating row-mass
deviation is not replaced by exact unit mass. The declared fee is not silently
replaced by an exact subtraction of represented charges. These choices preserve
the original native construction and make its limits explicit.

Terminal utility uses the exact arithmetic of the stored raw physical tables,
with normalization only at successful completed observations. The existing
admission theorem in `B49_GUARD.md` encloses its endpoint probability by the
internally computed value plus or minus `2^-41`. The same posterior band supplies
both terminal directions: `z=2P-1`, `SUBMIT1=z`, `SUBMIT0=-z`, `STOP=0`.
The law is a finite declared model law, not an authenticated market law or a
posterior confidence interval. A separate normalized-law proof does not replace
the raw branch law or transfer quantitative gains into this profile.

## Full-policy difference proof

Let `b` be the original selected policy and `c` the candidate selected policy.
First-index ties use the actual native score words. The engine computes outward
bands for both complete policy values in reverse tick order. Independently it
computes the coupled difference

\[
 \Delta(s)=A^b(s,c(s))+\sum_j p_{s,c(s),j}\Delta(s_j),\qquad
 A^b(s,a)=Q^b(s,a)-V^b(s).
\]

For an unchanged continuation action, the identical original-policy term and
the common fee cancel exactly, leaving only the weighted child differences.
For an unchanged terminal action the difference is exactly zero. Different
terminal decisions use the coefficient difference of the same `z` band, rather
than treating their posterior errors as independent. Other changed actions use
the complete advantage-plus-child-difference identity. The result is intersected
with an independently computed candidate-value-minus-original-value band.

Every interval operation rounds outward. Exact zero/one arithmetic identities
avoid artificial widening only where they are algebraic identities. No sign
clamp changes an unresolved lower bound into a noninferiority proof. A state with
a negative upper bound is reported as certified inferior; a band straddling zero
with a negative lower bound is reported as unresolved. Either refuses the edit.
Overflow, empty interval intersections and nonfinite arithmetic also refuse.

Qualification requires a nonnegative lower difference at every covered State
and a strictly positive declared-threshold-adjusted lower bound for the uniform
cohort root mean after the one declared edit cost. The integer cohort divisor is
represented exactly and the division itself is outward-rounded; a rounded
reciprocal is not substituted. All-state noninferiority is a gross-value statement.
The cost is caller-declared and is not independently calibrated. Uniform weights
on disclosed schedules are not a population or distribution-free guarantee.

The outward arithmetic and coupled proof follow the independently verified
offline general-policy prototype in `TrillionniumFoundation/hepta-private-ci`,
commit `f1ca96a7984b14527e4de5c761ada106030f2bad`,
`qualification/wsp_general_policy_delta_20261201/general_delta.rs`. Here graph,
features, scores, masks, fee words and endpoint bands are generated internally;
the offline program's caller-supplied graph is not an admission interface.

## Source identity and transaction ownership

The implementation digest starts with `hepta.policy-delta-guard-source.v1\0`.
For each file in the exact order of `weight_policy.rs::SOURCES`, it appends the
little-endian 64-bit path byte count, UTF-8 path, little-endian 64-bit source byte
count and complete source bytes. This includes the new interval and policy
modules, the reused source-bound physics helpers, the overlay adapter, parameter
arithmetic, artifact owner, file/model readers and Cargo.lock. Adding the profile
changes compiled helper source identities; it does not retrofit old evidence.

Read-only `plan` authenticates and evaluates without publishing. Its bounded
patch summary carries the canonical full patch digest, changed-word count and
the first 16 exact edits; both full checkpoints already bind the whole program.
`roundtrip` publishes through the existing immutable artifact owner, authenticates
the actual candidate F64 payload, evaluates it, and always publishes and verifies
the canonical inverse, including for a passing candidate. The retained task owns
the one effect admission and shared worker through compensation even if a caller
drops its waiter. Original input bytes are never overwritten.

Restoration failures are explicit and prevent acceptance. Errors before the
artifact owner returns an artifact identity remain within that owner's existing
publication contract. This adapter does not claim crash-completed compensation,
live activation, production deployment or support for arbitrary checkpoints.

## Required regression fixtures

The native unit and MCP tests include a complete 33-state physical schema whose
original policy always stops. The candidate pays `1/8` to read at tick zero,
then selects the endpoint direction from its actual new body/head. The original
one-step advantage is `-1/8`, while a `3/4`-accurate observation gives subsequent
expected utility `1/2`; the exact root difference is `3/8`. This verifies that
negative one-step advantage can be correctly accepted after full compensation.
Reversed terminal control, excessive declared cost, unresolved zero value,
forged words, physical-table edits and incomplete numerical admission refuse.
Dense parameter edits exercise bounded response serialization.

Research acceptance additionally uses the fixed disclosed actual
`GD128_FULL.MODEL.json.gz` candidate with SHA256
`133b5cdbdda6e80e3bbad2e9c5533e6ce013b4184a971dfcf1f8509d3bc6a557`
on old confirmation world 112, and the earlier fixed B49 candidate on the known
negative-transfer world 63. These are mechanism regressions selected from
already disclosed data. Passing them is not new independent model-quality
evidence, and a candidate's training origin is not changed by this validator.


## Fixed-layout transaction budget

The public generic tensor patch remains limited to 1,024 elements per call.
A full-policy plan can derive all 4,324 network words; its roundtrip therefore
uses a separate internal capability. Only the semantic adapter can construct
the opaque, non-deserializable capability, after authenticating the complete
source checkpoint, exact norm budget and lossless F64 overlay. The artifact
owner independently checks the exact tensor name network.f64, dtype F64,
one-dimensional shape [4324] and 34,592-byte extent before allowing the fixed
4,324-element budget. No JSON parameter selects this capacity.

The existing immutable publication, source hash check, locking and exact inverse
remain shared. The retained manifest kinds fixed_network_patch and
fixed_network_restore bind the larger budget to this fixed layout for recovery;
ordinary patch/restore retain their existing meaning and IDs. The 512 KiB
manifest limit and every store quota remain unchanged. Older executables fail
closed on the new manifest kinds; the corresponding source-bound executable is
required for recovery of these new artifacts.

The dense regression performs actual publication of all 4,324 changed F64 words,
native value refusal for no strict gain, and a full-byte inverse. The same valid
file is refused by the generic route at 1,025 elements, and the typed layout
validator refuses other names, dtypes, dimensions and storage extents.
