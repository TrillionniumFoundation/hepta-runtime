# WSP32: fixed WSP30 snapshot margin and complete-forward validation

## Actual result: 2026-12-14

The single frozen attempt completed at 14:31:00 UTC. All 2,784 native row checks
(1,500 Q and 1,284 fixed terminal comparisons), 1,004 original complete candidate
predictions and 1,004 separately budgeted hidden-layer audits passed. There were
zero native refusals, false acceptances, target-action mismatches, changed fixed
terminal words or hidden-word mismatches. No new optimizer or parameter edit ran.

The candidate improves 31 of 459 exposed IID states under each stored law and
leaves 428 unchanged; all 545 OOD states are unchanged under both laws. These are
the already known WSP26 target behaviors, now verified against the separately
frozen current-platform snapshot. They do not constitute new holdout improvement.

See [actual analysis](RESULTS_ANALYSIS.md), [complete result](evidence/host/run/RESULTS.json),
[independent evidence review](evidence/INDEPENDENT_ACTUAL_REVIEW.json) and
[root complete-archive audit](evidence/ROOT_ARCHIVE_AUDIT.json). Root independently
read and hash-verified all 20 members of the retained 606,632-byte private archive,
including its five private members, without loading the model or deserializing
private arrays. The audit script and its immutable source identity are retained.
Original WSP28 failure, original H mismatch and portability limitations remain.

## Original preparation contract

This package prepares a separate, current-platform validation of the **unchanged
WSP26 candidate**. Its input is the already completed WSP30 snapshot, not a new
call to prepare_world. WSP28's original feature-identity failure remains a
failure. WSP28/WSP29 expected hashes, WSP26 weights, fixed targets and numerical
gates are not replaced.

At source preparation, no actual model, native-kernel or solver call has run for
WSP32. A frozen protocol and a later COMPLETE receipt are required before any
scientific result can be claimed.

## Fixed input identities

| Input | Bound identity |
|---|---|
| Mother A, canonical JSON | a8ee86a325ff01069177f33b3c7f617d5d2fa7135336779d99a261e43a1a3ea2 |
| WSP26 candidate, canonical JSON | 3245dc1fd3de2606c222fdbb812d67409fcf8d368ce7f81dfe5a9bbb6664ab15 |
| Candidate gzip | ebbf0dab626ac7d44b75618e49f6df297dc3327fd9ac32286a9c9bd59e527385 |
| WSP30 private archive, 440923 bytes | 3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f |
| WSP30 observation protocol | 12aa39a621928438c40abeb2fc80698ce3d6dd5276572993baad063b5f22a231 |
| Qualified WSP28 kernel protocol | fdfc59856750d36fbb13af423018bafb2767fcdba9304bfc6b1070fb1cab701d |
| Existing direct HIA native image | dbc512b30fcf613f40ee332bb1f45503f3ed3ffef5c9342ecf3c86aab98649a2 |

The archive contains 13 public and 6 private members. It includes 459 IID and
545 OOD states. H hashes in this separate protocol are
600db1833111afe8b4fbc4bf0e4b69eed2f5c06acce7d453fde165c6c1543b2e
and e79a9bd37b4a05283f83d0d696d593bbf1636f4c1dc2b0cb6e823ef5a4c83dbe.
The original H hashes are also retained as different identities. A hash
difference supplies no numerical error magnitude.

## Fixed execution budget

| Operation | Budget |
|---|---:|
| New candidate, parameter edit, optimizer, training, LP | 0 |
| Original prepare_world, state enumeration, law reconstruction from a model | 0 |
| Q comparisons, each with 147 stored-word coordinates | 1500 |
| Fixed terminal comparisons, each with n=0 | 1284 |
| Native affine-margin calls | At most 2784, one per domain-valid row |
| Original complete candidate predict | 1004, one per frozen state |
| Additional original W1+tanh hidden audit | 1004 |
| Additional represent call for hidden audit | 0 |
| Whole scientific attempts | 1 |
| New holdout, target selection, candidate selection | 0 |

Every Q and terminal row is assembled in the original world/state/legal-action
order. The 1500 Q metadata records must reproduce the old metadata hash and
723 strict / 777 weak original index ties. Domain refusals, native refusals,
exact ties, subgrid strict terminal margins and conservative rejections are
reported separately for the Q and terminal groups. No inconvenient row is
silently omitted. An exception retains partial row/forward evidence; it does
not authorize another attempt.

## Exact stored-word contract

Let theta be the mother Q head, theta' the stored candidate Q head, and H the
frozen current-platform array. Each delta is

    Fraction(float(theta'[i])) - Fraction(float(theta[i]))

and not Fraction of the already rounded subtraction. The candidate identity
and all 147 changed Q words, exact infinity norm and exact squared norm must
match WSP26. Restoring its three Q rows to A must restore the full canonical
checkpoint; the fourth Belief row is additionally checked word for word.
All non-Q model content therefore remains bound to A.

For a target t and competitor j, Q rows store A_i and b_i such that

    b_i - A_i delta = exact_affine_score(theta', t) -
                     exact_affine_score(theta', j).

The source checks this identity on every row using rational arithmetic on the
stored binary64 words. The margin request is the original 1/65536 for every Q
comparison. No LP is called and no bound is optimized.

For two fixed terminal actions, n=0 and the RHS is exactly

    Fraction(snapshot_machine_score[t]) -
    Fraction(snapshot_machine_score[j]).

This avoids treating ideal sigmoid values as machine scores. Argmax selects
the lower action index on equality. Accordingly, t > j requires a strict
positive difference; t < j permits zero. The native requested margin is 2^-58
for strict terminal rows and zero for weak rows. The strict grid gate is
conservative: a positive difference below the grid can be rejected. This is
**not** a floating-point or cross-platform error bound.

The existing kernel outward-encodes coefficients/delta in Q29 and RHS/margin in
Q58, computes the interval in direct HIA integer code and compares its lower
endpoint with the requested threshold. Each result is checked against the
unchanged independent Fraction interval oracle. The original coefficient,
delta, RHS, term-count, buffer and image domains are preserved. The original
native qualification is not rerun.

## Complete execution is an independent gate

An H matrix times the new Q head does not establish complete model execution.
The validator invokes the original pinned ordinary NumpyPolicy.predict for
each frozen public/state pair. It checks all scores, original action masks,
fixed target actions, the index tie rule, the original machine Q margin
1/131072 and bitwise equality of all three fixed terminal score words.

The original predict returns mass and bank, but not its inline hidden
temporary. The budgeted hidden audit independently recomputes

    tanh(W1 @ np.r_[original_public_features, returned_mass, returned_bank] + b1)

with the same expression/layout as prepare_world, and appends the exact bias
coordinate. Its 49 stored words per state must equal the snapshot H. It does
not claim to capture the hidden array from inside predict; no monkeypatch,
trace hook, second represent call or batched substitute reduction is used.

Actions are evaluated against both frozen learned and independent point-law
graphs. The source reconstructs their previously stored exact normalized edge
records and verifies their hashes. Fraction Bellman values are exact **for
these finite rational graphs**. The original floating DAG calculation is
reported separately. All-state retention relative to the frozen A policy and
the fixed target value hashes must hold. This is not a claim about unknown
deployment laws, general NDU feasibility or global optimality.

## Numerical profile gates

Before and after actual execution, the validator uses the exact WSP30
profile_runtime.py. It checks the observed Python executable, Python/NumPy/
SciPy versions, CPU/kernel/libc/affinity, declared dispatch/configuration keys,
selected modules and thread pools. Every previously observed loaded numerical
binary identity must still be present; a different identity with a required
basename fails. Additional noncolliding libraries are disclosed and cannot
replace a required identity.

This is a bounded fingerprint, not a proof of every numerical instruction.
The bitwise H, terminal-word and actual-forward gates remain necessary.
A profile change fails the attempt. It does not trigger a new snapshot,
library search, SIMD change, tolerance relaxation or automatic retry.

## Preparation and review sequence

1. Review the eight Python files and this contract.
2. Create an immutable source seal for common.py, gate_rows.py and
   qualify_rows.py, tied to the existing WSP28 kernel protocol.
3. Run qualify_rows.py once on its ten tiny host-only cases: six terminal
   tie/grid cases, one single-term interval, one stored-word subtraction,
   one two-synthetic-state assembly and one profile identity check. This
   reads no checkpoint or snapshot and makes zero model/native/solver calls.
4. Run freeze_protocol.py with the existing WSP28 and WSP30 protocol roots
   and the successful qualification. It creates PROTOCOL_FROZEN.json with
   hashes for all eight sources, identities, budgets and output allowlists.
5. Independently review the resulting frozen protocol and transport. Only
   then run run_validation.py once in the same bound WSP30 runtime/profile.

The runner requires explicit absolute paths for --research-root, --wsp28-root,
--snapshot, --incumbent, --target, --output and --private-output. It never
downloads sources or changes dependencies. The native target is the existing
WSP28 target directory, not a rebuilt image. Public/private output directories
are create-only and separate from all frozen source/input directories.

## Evidence and limits

Public outputs contain group counts, hashes, finite margin summaries, profile
identity checks and complete-forward/value summaries. Private outputs retain
every row's exact values, full candidate scores, independent hidden audits
and detailed profiles. No checkpoint is rewritten or serialized. The input
checkpoint and snapshot/native image identities are rechecked at completion.

Passing this package would discharge only the declared current-platform,
previously exposed 1004-state instance for the unchanged candidate. It would
not turn old WSP28 into a pass, prove a cross-platform error bound, establish
new-holdout capability, validate an entire native neural-network forward or
authorize production adoption. A rejected or interrupted attempt remains
evidence and does not enlarge the budget.

See ../wsp30_platform_identity_diagnostic/NUMERICAL_REPLAY_OPTIONS.md for the
source-level H path, the missing original reference arrays, and the distinct
reference-capture and portability obligations.

## Source preparation revision

The first preparation protocol (a7b51bee0b913f9d13679923671afd354c6ecf00c163915b54b7669f894f0e9d)
was never scientifically executed. Static review identified that the live
libc_version tuple must be compared with the same JSON representation stored
as a list. The second preparation uses exact canonical JSON comparison of
profile values and includes this boundary in the existing tiny profile check.
The first 10-check host receipt is retained; the corrected source receives its
own 10-check receipt and source seal. Total preparation qualification is 20
tiny host checks with zero model, native, solver or checkpoint calls. Scientific
budgets, snapshot identities and numerical gates are unchanged.
