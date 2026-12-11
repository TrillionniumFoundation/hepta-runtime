# Frozen rows to a bounded Laya adapter proposal

The Linux research library exposes `hepta_runtime::weight_least_squares`.
It now solves for coefficients from caller-frozen rows and residuals rather than
requiring an externally solved coefficient vector. It does not infer the target,
construct the training set or a protected basis, prove dataset provenance,
enable a model, authorize acceptance, or change a running trainer.

## Contract

1. Bind the exact ordered little-endian binary64 design X, target residual b,
   original training data, target recipe, protocol, full predecessor snapshot,
   orthogonal basis and declared evaluation context in `FrozenPlanProvenance`.
   The trusted host must independently authenticate that closure.
2. Use `FrozenLeastSquaresDesign::from_rows(rank, X, b, provenance)`. Only
   finite row inputs are accepted. The rank is 1–64, there are at most 65,536
   rows and at least as many rows as columns. The normal equations are formed
   internally, never accepted as a caller-supplied matrix. Columns must have
   full numerical rank. Nonpositive pivots, nonfinite arithmetic, an unresolved
   KKT check or estimated condition number above 1e12 are refusals.
3. `solve(R)` minimizes half the squared residual on the continuous Euclidean
   ball with strictly positive, representable radius R. It uses compensated
   accumulation, Cholesky triangular solves and monotone multiplier bisection.
   Interior solutions use multiplier zero. An outward upper bound on the
   coefficient norm must be no greater than R.
4. `plan_laya_edit(parent, basis, design, budget)` reuses the existing exact
   represented-F32 radius checker and conservative projection-error gate.
   Only a typed represented effective-radius miss triggers another solve.
   The fixed continuous factors are 1, 1−2^-24, 1−2^-20, 1−2^-16 and 1−2^-12.
   The materialization budgets remain unchanged. Every attempted solve and
   typed radius refusal is retained. Other input, identity, error or parameter
   budget failures return immediately. No attempt is silently approved.
5. `LayaLeastSquaresPlan::prepare(owner, nonce)` hashes the full plan, attempts
   and materialization receipt into the owner intent. It can stage only the
   exact compiled bytes and bound evaluation context. Independent evaluation,
   current authorization and the existing owner CAS are still required.
   No selector, verifier, rollback or publication permission is created here.

## Numerical interpretation

For f(x) = 0.5 ||Xx−b||² and feasible x, convexity gives the supporting bound

    f(x) − min_{||z||≤R} f(z) ≤ xᵀ∇f(x) + R ||∇f(x)||.

The normal-equation stationarity, complementarity, condition estimate and
ordinary objective are diagnostics. The objective bracket and supporting gap
are recomputed directly from the original X,b, widening nontrivial elementary
operations by one representable value on the qualified IEEE binary64 host.
Overflow is refused. The bound against the original ball adds the radius
difference times the gradient norm upper bound if a smaller ball was solved.
This distinguishes continuous optimization error from a deliberate shrink.
The independent audit checked the exact represented inputs, nearest-even
stored F32 words and continuous bounds in integer/rational arithmetic.
This is not an optimum over the stored F32 lattice, a proof of economic value,
or a whole-model optimum.

## Actual-artifact qualification

Read `PROTOCOL.md` for the original 2,758 × 64 design and
`PROTECTED_PROTOCOL.md` for the independently prepared 2,758 × 50 nullspace
design. The latter is provided by the host, not discovered by this solver.
Both use the same archived 394 × 7 row-target objective, the complete frozen
base identity, the original parent adapter and the fourteen protected rows.
Only the direct target and three fixed radii are exercised by this Rust
qualification. The external protected protocol also defines other comparators;
those are not additional Rust solver claims.

The strict effective radii remain 0.002, 0.42 and 4.2. The qualification uses
storage error limit 2e−7 and parameter norm limit 5,000 for the full three-radius
range. The protected raw-logit tolerance remains 1e−6. Each proposal stages
through a real temporary isolated owner; the current snapshot stays at its
parent. No proposal is approved or published. The protected check here is on
archived affine hidden-state words only. No current-kernel or complete-forward
protection, independent evaluation receipt or held-out performance is claimed.

- Rank 64: the 0.42 proposal requires the first fixed shrink; all three satisfy
  strict stored radii but **all three fail** the archived affine guard.
- Rank 50: the 4.2 proposal requires the first fixed shrink. All three satisfy
  both archived affine and stored radius checks, and match the independent
  eigen-reference adapter bytes. No claim is made about the actual live kernel.
- Any automatic qualification for a new candidate still needs independent
  evidence and the explicitly frozen guards. A represented-radius pass alone
  does not select an edit. For the three protected cases the first represented
  radius pass also met the separately checked affine gate.

The independent audit summary in `evidence/independent_replay.json` omits raw
weights, source rows, coefficient vectors and protected dot products. It pins
the separate audit, verifier and detailed private evidence by hash.

## Reproduce

From this directory:

```sh
cargo +1.95.0 test --locked
cargo +1.95.0 clippy --all-targets --locked -- -D warnings
cargo +1.95.0 run --locked -- private private/new-results
```

The first two commands use public source only. The last requires the exact
separately retained fixture files named in `fixtures_manifest.json`; private
output must not already exist. Its full receipts contain coefficients and
remain outside git. The recorded offline commands reuse the existing basis
qualification target directory. The tests focus on known interior and active
solutions, rank and arithmetic failures, row identities and missing base.
The original basis regression suite additionally checks actual-artifact
compilation, the original unshrunk 0.42 refusal, identity and storage limits.
