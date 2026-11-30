# Native conditional incremental ordered-value replay

## Purpose and authority

This is the Rust port of the retained Python incremental upper-DP kernel used by the
completed four-ray event partition. It does not run the old study again. It operates
on a caller-provided, already authenticated DAG, complete allowed masks and complete
baseline value words. Construction checks structure and finite values but does not
recompute or authenticate that baseline.

All output flags for source, original baseline, numeric environment, shared-head
feasibility, quality and promotion remain false. There is no file reader, model call,
weight writer, policy-adoption capability or production endpoint. Integrating this
kernel with authenticated original graph/state ordering and the event planner is a
separate, presently unexecuted step.

## Numerical contract

The six action IDs are the original research DAG slots. Terminal slots are 0, 4
and 5; slots 1, 2 and 3 are continuation actions. These are not broker orders.

Each continuation value starts at positive zero. In original edge order it skips
probabilities equal to zero (including negative zero), then performs the separate
binary64 subtraction, multiplication and addition. There is no fused multiply-add,
reassociation or summation reordering. Every intermediate must be finite. The
arithmetic lemma is conditional on the original fixed round-to-nearest-even,
gradual-underflow environment and strict ordinary Rust operations; this library
does not attest the host floating-point control state.

Candidates are visited in ascending action ID, and only a strictly larger value
replaces the current best. That preserves the smallest-action tie rule and the
selected value's original signed-zero word. It is deliberately not Rust f64::max.

## Validated graph and ownership

Graphs contain at most 20,000 states and 200,000 stored edges. The complete order
must be a topological permutation; all edges point strictly forward. Probability
and fee words are finite and probabilities nonnegative. Probability rows need not
sum to one for replay equality. Every allowed mask is a nonempty six-bit subset
of its legal mask. All six terminal slots and all three edge slots are retained.

Rust ownership moves the arithmetic arrays into private engine state. No mutable
view of the graph, masks or values is exposed. Semantic state identity, graph
provenance, checkpoint provenance and correctness of the supplied baseline remain
caller obligations. These structural caps do not bound memory used by an external
parser before construction.

Predecessors include every legal continuation edge with nonzero probability,
including currently disallowed or nonmaximizing actions. Sets deduplicate scheduling
only; original duplicate arithmetic edges remain in their original order.

## Incremental invariant and proof

Every change is validated before mutation. All valid mask replacements are applied
simultaneously. The priority queue selects the greatest topological rank, not the
greatest node ID.

Assume the supplied old value array equals the complete original ordered upper DP.
A node outside the backward dependency closure of changed masks has identical
inputs and retains its value word. For a queued node, every successor whose word
can change has greater rank and is finalized before the node is processed.
Replaying the same finite ordered arithmetic and tie rule therefore yields exactly
the word of a full new reverse-order DP. Only a changed complete 64-bit word can
change a predecessor's arithmetic input, so only that event schedules predecessors.
The word comparison includes negative and positive zero.

All new scheduling moves strictly to lower rank. Consequently no processed node
can need another evaluation during the same update. Encountering such an event is
an error rather than an ignored inconsistency. Masks may add or remove actions;
no monotonicity of masks or values is assumed. An action-only tie change with an
unchanged value word has no downstream effect.

This proves replay equality to the same relaxed upper DP, not existence of one
shared head realizing all selected actions. The original model, action intervals
and global-alpha cover must still be bound by the consumer.

## Failure and accounting

Input validation failure preserves usable prior state. Once mutation begins, any
cooperative budget, arithmetic or ledger error leaves the engine permanently
unusable. The retained attempt contains every completed mask replacement and value
word change, its recomputation count, and the error. Accessors and later updates
refuse a partial state. Completion is marked only after the final budget and ledger
check; a failed attempt cannot masquerade as a complete initial-value receipt.

This is in-process error handling, not crash recovery. The external owner remains
responsible for durable prefix records, hard process budgets, cancellation, reaping,
and not resubmitting an unknown attempt. The existing source-bound model-edit
transaction supplies a different inverse-parameter recovery mechanism; this DP
kernel grants no such authority.

## New manufactured controls

1. Chain propagation under action addition and removal, plus a changed maximizing
   action with an identical word that stops predecessor evaluation.
2. Simultaneous ancestor and descendant changes on a diamond with nontrivial IDs,
   duplicate edges and dormant legal actions; explicit cancellation and FMA-sensitive
   folds check the required separate arithmetic order.
3. Signed-zero ties and value-word changes; a positive-probability edge propagates
   while a negative-zero probability edge does not.
4. Pre-mutation validation rejection followed by an injected failure after a real
   value change; the retained prefix survives, completion remains false and the
   engine refuses further use.

Only these four new native controls execute. Prior scalar, common-alpha and event
controls are not replayed. All graphs are public manufactured fixtures, not original
model inputs. Build/lint, the already-built test child, and driver cost remain separate.

## Sources

- Python kernel and theory: hepta-private-ci commit
  4e1ed7fdc25bb0df2ac71bab6a600c4b89da4449,
  qualification/wsp_affine_ray_bound_20261130/event_sweep_v4/.
- Native event-parent evidence: hepta-runtime commit
  70ba3c9a00a533cc887b09717fe90c0349d501cb, PR 253.
