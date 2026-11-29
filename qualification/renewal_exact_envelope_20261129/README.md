# Native exact fixed-B envelope

This adds a pure native consumer of the opaque CompleteGraph created by the
source constructor. It accepts no caller graph, cached values, target actions,
occupancy, witness rows or candidate weights. The unchanged model's actual six
scores determine its current policy and the fixed terminal action.

For each represented state s, let t_B(s) be the lowest-index maximum of the
stored network's terminal scores 0/4/5. The allowed fixed-B action set contains
t_B plus every legal WAIT/READ/REPAIR action. This evaluator computes

    U_B(s) = max( r(s,t_B), sum_edge p(edge) * (U_B(child) - fee(edge)) )

with **exact dyadic arithmetic on the already represented binary64 graph
coefficients**. It also evaluates the current six-score argmax policy V in
the same exact domain, verifies U_B >= V at every state, and returns the
initial gap, all optimal action masks, lowest-index optimal policy, that
policy's positive support and the union of all optimal positive supports.

## What the bound proves

Backward induction on the complete finite DAG proves U_B is the maximum over
arbitrary deterministic state policies with these fixed terminal choices.
No exact unit row-sum assumption is required for this algebraic upper bound:
nonnegative coefficients and acyclicity suffice. This does not turn a slightly
non-unit represented row into a physically normalized transition law. The
underlying constructor's original normalization admission remains unchanged.

If every action on the canonical policy's positive support is uniquely optimal,
every deterministic policy attaining U_B at the initial state must select
those same actions there. The support is a Boolean positive-edge closure:
an underflowing product of very small positive transition weights cannot
silently delete a necessary state.

This is an upper bound on bounded Q147 realizability, not a proof of its
attainability. It supplies neither a candidate, a neural feasibility result,
a radius certificate nor a global NDU optimizer. No model edit, gradient,
training, fresh data or deployment is involved.

## Exact arithmetic and limits

Every finite F64 is decoded from its bits as a signed integer times a power
of two. Addition, subtraction, multiplication and comparison use bounded
num-bigint 0.5.1 integers and exact exponent alignment. Normalization removes
powers of two exactly; signed zero becomes the unique exact zero. NaN/Inf,
8,192-bit intermediate/alignment/product limits, exponent magnitude above
16,384, a million attempted arithmetic operations, an expired shared deadline
or a proof serialization above 16 MiB refuse the entire certificate. A refusal
is UNKNOWN for mathematical feasibility, never an exclusion proof.

The existing source constructor and this consumer both accept an outer
deadline so a future owned route can use one admission allowance. The default
standalone calls each have a 30-second cooperative bound. These pure functions
do not themselves create a durable experiment budget or external owner
authority. Failed-work accounting and cleanup remain the future server
controller's obligations; an error is not zero-cost evidence.

The serialized exact value is coefficient_hex * 2^exponent2. The integer is
odd unless zero, whose exponent is zero. Values are not silently converted
back to F64 before comparison or proof hashing. Hashing of the proof is
streamed to a bounded in-memory digest sink.

## Source and permission boundaries

The result binds the graph's complete content hash, graph-source hash,
checkpoint/public bytes and exact-consumer source hash. The latter covers
exact_envelope.rs and fixed_dyadic.rs, length-delimited in that order; its
scope is not the full binary, dependencies or Runtime authorization layer.
The graph-source hash remains separately bound. Cargo.lock and source pins
are retained by qualification.

This interface is a library export only. Root Cargo.toml/Cargo.lock and all MCP
schemas, generic byte/word caps, mutation capabilities and production adoption
remain unchanged. The only integer dependency is already used by Runtime;
the separate qualification lock derives its exact versions/checksums from
existing Runtime and standalone trace locks, then requires Cargo --locked.

The flags for external authentication, original-host/libm numeric parity,
bounded-neural optimality, actual quality, edit permission and production
adoption remain false. Exact represented-graph arithmetic alone does not
authenticate the original data or repair an encoder arithmetic discrepancy.

## Qualification

Ten new public controls cover exact finite F64 extremes, signed zero,
0.1 + 0.2 - 0.3 = 2^-55 in the stored-value domain, subnormal products,
arithmetic/deadline refusal, an all-zero 469-state exact envelope and complete
optimal union, a closed-form six-WAIT loss of 3/4, proof source binding, and
a positive-support path whose F64 probability product underflows.

The independent deterministic-path control constructs a public model whose
latent endpoint is certainly positive but whose fixed Belief crosses from
PUT to STOP to CALL as the boundary advances. Exhaustive forward enumeration
of every deterministic path is compared with the reverse Bellman pass.
Its independently known optimum is WAIT four boundaries then CALL:
U_B=1/2, current policy=-1, gap=3/2. This exercises actual source generation,
hidden/readout execution and exact value evaluation, with no mock A/b matrix.

The same standalone crate also reruns the eleven public source-graph controls
because the exact consumer depends on that constructor. These synthetic
forwards are explicitly counted; only the exact-value stage has zero new
neural forwards. Original checkpoints, old scientific cohorts and frozen
three-parent compiler experiments are not replayed. All private five-parent
parity and production integration gates remain separate.

The 16 MiB byte limit applies to the streamed proof tuple. It does not cap an external serialization of the complete `ExactEnvelope`. A future owner must account actual elapsed/CPU work on refusal; a returned error carries no partial certificate or zero-work claim.
