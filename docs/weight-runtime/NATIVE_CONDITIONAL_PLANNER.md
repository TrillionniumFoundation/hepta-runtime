# Native conditional Q147 planner

This increment adds a native Rust planning operation and the authenticated
`weight_program_plan` tool to the existing private weight-program owner. It
does not publish or activate a checkpoint.

## Inputs and binding

The core operation is `plan_neuron_charge244_q147`. Its complete original
`anchor` is admitted through the existing HeptaNeuron JSON parser. The supplied
`summary` contains a complete HNPLAN01 packet, exactly 147 columns and 1–2048
rows; 49 fixed B storage words; 1–32 uniquely named source commitments; and a
length-framed summary binding. The fixed structural condition is canonical +0
for all 48 charge-column words. The request remains within the existing 16 MiB
owner and worker limit.

The summary binds the complete original anchor SHA, protected model identity,
problem SHA, complete B49-word SHA, ordered named-source commitment and dimensions.
Each source entry frames its name, declared byte count and SHA; the sequence also
frames its count. These are commitments supplied by the caller. They neither
authenticate the referenced producer nor prove that the halfspaces correctly
represent the physical graph, feature semantics, or desired objective.

## Planning and exact stored-word checks

The numerical solver is the previously qualified bounded two-pass QR active-set
algorithm. The new caller may only reduce its original 45-second wall allowance;
this tool uses 15 seconds without changing arithmetic order or iteration caps.
The worker still enforces the existing 25-second CPU, 768 MiB address-space and
60-second outer transport limits. Interrupted work remains unconfirmed under its
original identity; it is never automatically run again.

The solver returns a numerical proposal or abstention. A proposal is materialized
through the typed ISA on private owned parameters: SCALE0 and ADD0 for canonical
charge zeros; ADD of the proposed Q delta to the original anchor; and SCALE0 plus
ADD of the fixed B words. Complete JSON serialize/readmission must preserve the
244 stored words and every protected value. An unrepresentable signed-zero B
condition abstains rather than silently changing the condition.

The original independent exact budgets remain mandatory:
`4 ||head196 - anchor_head196||² <= ||anchor_Q147||²` and
`||charge48 - anchor_charge48||² <= ||anchor_charge48||²`.
The structural cost is not free and is not hidden in the head ball.

Each supplied affine row is also evaluated with the exact difference of the
actual stored candidate and anchor F64 words. The report gives the minimum exact
slack and every negative-row index. A numerical KKT success may have negative
exact slacks; this does not turn into an exact feasibility or optimality claim.
A later full-network transaction is mandatory even when all supplied rows pass.

The private temporary ISA parameters are restored before the plan returns.
A ready report contains a five-instruction typed program, its complete SHA, the
required original parent SHA and the planned candidate SHA. It contains no final
checkpoint artifact and asserts no policy-quality acceptance. A later transaction
must use that original parent and anchor, execute the program, and recompute
X85→hidden→scores→legal actions→exact DAG values before accepting or restoring
the complete original bytes.

## Durable owner and scope

Planning uses the same authenticated owner, current policy, confined input capture,
effect-owner permit, retained lease, isolated worker, immutable intent/terminal,
complete artifact hashing and 64 KiB pages as execution. Planner-only invocation
has a distinct request identity; a nonplanning bundle is retained as an explicit
input rejection without dispatching a worker. Reconciliation never dispatches
either a completed or an unconfirmed original again.

The new code supports conditional convex numerical proposals in this declared
family. It is not a proof of nonconvex global optimality over the network, a
held-out quality result, a reconstruction of hidden external source artifacts, or
a live deployment mechanism. Compiler-produced summaries can be independently
audited against their complete graph and native readout evidence, but the planner
does not smuggle that external proof into its own scope.
