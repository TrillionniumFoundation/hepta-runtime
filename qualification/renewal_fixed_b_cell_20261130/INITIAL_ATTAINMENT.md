# Initial-value attainment from an opaque stored candidate

`certify_initial_attainment(cell, stored, work)` consumes the existing opaque
`FixedBCell` and `StoredFeasibleEvidence` for one world. It returns an opaque,
serializable identity and SHA256 commitment for the candidate's initial value.
It accepts no hidden rows, scores, target actions, edges, candidate words,
optimization results, or caller-authored certificate.

## Mathematical contract

The authenticated complete source graph is a finite DAG. Each stored positive
edge has a represented finite weight `p > 0`, a finite fee, and a strictly later
target. Zero-weight outcomes are absent from the positive graph. Let the fixed
Belief choose terminal action `b(s)`, with represented terminal payoff `r(s)`.
Treat every stored number as an exact real dyadic. The existing opaque envelope
has already evaluated

`U(s) = max(r(s), max_a sum_e p_e (U(target_e) - fee_e))`,

where the continuation maximum includes every legal continuation. Its canonical
action is the lowest action index attaining the maximum. The stored edge weights
need only be nonnegative for this monotonicity argument; exact unit row sums are
not an additional premise. This is the represented graph's algebraic value.

Let `C` be the Boolean positive-support closure from initial node 0 under the
canonical actions. The cell is bound to this complete graph and this envelope.
The prior stored checker has independently verified the final represented head:
all 196 words are finite, the 49 Belief words are bit-identical, the Q147 delta
satisfies the exact radius and exact inner inequalities, and its actual native
six-score argmax equals the canonical action at every node of `C`.

At a terminal node of `C`, the candidate's value is `r(s) = U(s)`. At a selected
continuation node, every positive successor belongs to `C`. Reverse topological
induction therefore gives `V_candidate(s) = U(s)` at that node as well. Thus
`V_candidate(0) = U(0)`. Nodes outside `C` require no optimality assertion.

The new function reuses this evidence; it performs no value DP, exact arithmetic,
neural forward, numerical optimization, or checkpoint write. It checks both opaque
objects' source and content commitments, including streaming the full graph and
envelope canonical encodings. It separately replays the complete canonical
positive-support closure, verifies legal-continuation completeness, positive
topological edges, lowest-index ties, the exact support list, and the count of
already observed candidate actions. It emits the envelope's exact initial upper
value, the parent's exact initial value, and their previously computed gap.

## Scope and boundaries

The certificate concerns the represented native graph and its fixed numeric
profile. The prior original NumPy-to-native strict result remains 0/5. No original
NumPy parity, current-host numeric attestation, other world, fresh-data result,
global NDU objective, minimum Q147 edit, or production ownership is certified.
The function does not produce a `VerifiedPlan` or mutation/adoption grant.

The old original fit53 trial remains frozen at its original source and executable.
This added function has not been run on that checkpoint. Its persisted JSON
receipts cannot be deserialized into these opaque inputs; the function is intended
for a later same-process caller that already holds the verified source objects.

The proof relies on the existing source constructor and exact envelope evaluator,
not on an independent reimplementation of their mathematics. Their content hashes
are rechecked without recomputing their values. Hashes bind provenance but do not
authenticate a production owner or an entire executable closure.

## Bounded work and failures

The scope is exactly one world with at most 8,192 complete nodes and 1,000,000
positive edges. It shares the cell Work ledger's lowerable 32 MiB canonical-stream
budget and deadline of at most 60 seconds. The final receipt is at most 64 KiB.
Stream hashing avoids allocating another complete graph encoding. The limits are
cooperative; they are not process isolation or hard preemption guarantees.

Every attempted operation and byte count remains in the caller's Work object on
failure. An expired deadline, byte limit, incomplete positive support, mismatched
parent, or noncanonical tie returns no certificate. `initial_attainment_completed`
is incremented only after the complete receipt passes its final budget check.

Only the two new public controls are scheduled. Two manufactured graph/envelope
constructions and one stored-head verification are explicitly charged as fixture
setup; the certificate itself has zero hidden/readout forwards and zero DPs.
The controls cover an attained upper bound with zero gain, a genuine different
parent, a missing positive successor, duplicate support, incorrect canonical ties,
expired admission, and exhaustion at the final receipt. Original model calls,
optimizers, and writes are zero.
