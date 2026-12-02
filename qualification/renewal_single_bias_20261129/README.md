# Original single-bias native research compiler

This isolated Rust crate derives, exactly sweeps and replays one original Q147 bias from a content-bound known Renewal checkpoint and the opaque complete graph / exact envelope types. It does not accept caller-provided carry values, scores, action tables, halfspaces or utility certificates.

The code is a native implementation of the conditional single-bias mathematics in private-ci PR7465 (fixed source 478100f05cbf5075e8f34035edf8ed7d086430e7). The existing source graph and exact-envelope modules are reused unchanged from Runtime PR214 source 5f3df6fa1937594fe417e4ce189fff9d53adf106. Root Cargo files and production MCP routes are unchanged.

## Public API

1. `derive(pairs, original_checkpoint_json, Action, weights, &mut Work)` binds the original full JSON SHA, all 196 original head words, every typed graph and its corresponding typed exact envelope. It internally reconstructs the selected row's fixed 48-product carry and checks the original scalar score word against every stored native source row. The only supported objective weights are nonnegative finite binary64 coefficients, with at least one positive weight; equal weights are all 1.
2. `sweep(&Program, &mut Work)` computes the maximal represented bias interval in the original full Q147 radius. It groups all states with the same first winning word, evaluates each complete cell exactly, protects every world's original value (including zero-weight worlds), and chooses the highest exact objective. Ties minimize distance to the original word, prefer the original word when possible, then use finite-word order with negative zero before positive zero.
3. `verify(&Program, &Plan, &mut Work)` independently replays the source-derived schedule and optimization, then compares all proof fields except work. The returned wrapper grants no write or adoption authority.

A plan binds a candidate 196-word head hash and its sole proposed bias word. It does not serialize or replace the full checkpoint. The other 146 Q coefficients and all 49 Belief words are protected. No candidate parameter file is published by this library.

## Exact and floating boundaries

The original radius is exactly `4*(b-b0)^2 <= sum(Q0^2)` on the 147 represented original Q values. Its endpoints are found in the entire finite binary64 word domain, without a floating square root. All other Q coordinates remain at their original values; this is not an extra radius for an already edited head.

The fixed source circuit computes 48 separate products, the eight-lane 47-add reduction, the bias addition, then the final `+0`. Under the declared round-to-nearest/ties-to-even and gradual-underflow premise, the varying scalar is `+0 + RN(carry48 + bias)`. The carry is reconstructed from the original checkpoint and generated H49. An old rounded logit plus a proposed delta is not used.

A score event comes from the exact midpoint of adjacent *numeric* binary64 scores, with an open or closed bound selected by ties-to-even and the model's lowest-action-index argmax. Exact dyadic arithmetic finds the first represented bias satisfying this bound. The actual scalar result and its adjacent predecessor are checked. Both signed-zero parameter words remain in the domain even though the outer `+0` gives the same score.

All possible source states contribute events. Individual switches sharing one threshold are applied together before any objective is observed. The original policy cell is independently replayed against the typed exact incumbent. Every selected value is checked between its incumbent and the typed fixed-B upper envelope.

## Frozen limits and failure behavior

One Work object shares a cooperative deadline of at most 60 seconds across derivation, sweeps and verification. Limits can only shrink and spent counters are retained. The initial contract permits at most 32 worlds, 20,000 aggregate states, 1 MiB checkpoint input, 10,000,000 counted exact arithmetic operations, 2,000,000 policy-DP node visits, 1,000,000 scalar score calls, 8,192 integer bits, 16,384 absolute dyadic exponent, and 65,536 serialized certificate bytes. These are explicit refusal limits, not a claim that every admitted-size graph finishes.

The graph generator and initial envelope have their own existing work/deadline contracts. They are not included in the new Work's 60 seconds. The CI receipt separately records their actual synthetic hidden/head forwards and envelope work, plus the complete already-built test child CPU and elapsed time. Build/lint cost is separate.

Missing coverage, finite-score failure, stale source binding, a work/deadline cap, a replay discrepancy or final certificate overflow returns an error without an optimum certificate. The projected completed-work ledger is included *before* the output-size check and the owner's completed count is advanced only after that check. Failed work prefixes are retained. The public controls include the zero-word and late-certificate-size counterexamples found in the Python reference.

## Scope of the conclusion

A successful plan establishes a conditional global optimum **only for this one original bias, these complete represented graphs, this fixed objective and these per-world safety constraints**. It does not establish a Q147/global NDU optimum, new generalization, market value, a production authorization or a complete model-store transaction.

External source authority, the actual host floating environment, original NumPy/native model parity, a newly serialized full checkpoint, production adoption and write permission remain explicit false fields. In particular, PR215's five original checkpoint parity experiment is still separately queued; these public manufactured controls cannot satisfy it. Content hashes bind identities but do not authenticate external ownership.

## Qualification

`PROTOCOL.json` freezes the source closure and eight public manufactured controls. The bounded source CI compiles with locked dependencies on Rust 1.95, denies Clippy warnings and executes only this new crate's eight tests. Five manufactured complete graph/envelope constructions are measured; no original private model, data package, optimizer run or remote execution is requested.

Current execution status is recorded in separate evidence. Until that evidence exists, source publication is not a passed numerical qualification.
