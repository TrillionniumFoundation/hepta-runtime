# A separate finite-model nested path-utility profile

`hepta_runtime::weight_path_utility` is a pure Rust computation module. It does
not replace native NDU semantics, inspect weights, operate orders, register an
MCP tool, grant edit or evaluation authority, or change a live policy. Its new
objective ID is:

`hepta.research.path_utility.iid_uniform_fit.max2.gamma15over16.clip4.v1`

The exact research protocol is preserved in `PROTOCOL.md`, SHA-256
`6c7b7ac1ae3deb8596b997b80d99eeae16f425c470c5bfea0232482432c8572f`.
Existing scalar-Q evidence, action bounds and approval records cannot be reused
under this new objective. The host must bind the complete actual objective,
model, calibrator, ordered inputs, support, cost panel, normalization and
numerical environment before relying on an evaluation. The profile name and
protocol digest do not supply those identities or a trusted evaluation.

## Why the prefix matters

The model samples each next feature state uniformly and independently from a
supplied panel, then one of seven conditional outcomes. A trade reward equals
direction times its support atom minus cost. WAIT yields zero. There are at most
four slots and two trades. Let `f_r(x) = clip(r + (15/16)x, -4, 4)`. The goal
is the expectation of the **realized nested functional**
`f_r0(f_r1(f_r2(f_r3(0))))`, not clipping a previous conditional mean.

For example, after reward 3, a continuation worth +4 with probability 3/4 and
−4 otherwise has mean 2. Clipping after replacing that continuation with its
mean gives 4. The realized nested functional has expectation 45/16, below a
competing value of 3. Moving expectation through clipping can change the action.

The past has an exact finite representation `T(x) = clip(A + G*x, L, U)`.
Initially it is the identity on [−4,4]. Composing with a newly observed reward
updates `A ← A+G*r`, `G ← G*(15/16)`, and bounds to the **old** `T(-4)` and
`T(+4)`. This follows because the affine map is monotone (`G ≥ 0`), so clipping
its input and then its output is equivalent to clipping the composed affine
map to the images of the input endpoints. The terminal payoff is `T(0)`.

For each remaining time, budget and prefix, maximize after observing the current
feature state, average conditional payoff over its outcomes, then average over
future iid fit states. With one trade left, executing it leaves only zero future
rewards, so its exact payoff is `T(clip(r))`. With two trades, expand the first
trade and use the one-budget calculation for the continuation. Backward induction
therefore gives the optimum **for this declared finite model** and causal
policies with known completed rewards. This is not global optimization of neural
weights or a result about the true market distribution.

`fixed_scalar_policy_value` evaluates the old mean-Q policy on the same realized
path functional. `scalar_surrogate_value` separately exposes that policy's old
scalar objective. These values need not coincide.

## Inputs and bounded behavior

`PlanningModel::new(Vec<[f64; 7]>, Vec<f64>)` accepts 1–32 equally likely fit
states. Each conditional row is finite, nonnegative and normalized from positive
finite mass. The maximum correction is returned for audit. `Prefix::new` checks
the finite monotone clipped domain, and `append` rejects a non-finite reward or
overflow. Unknown realized rewards are not zero. Handling delayed observations,
missing slots and provenance belongs to the caller, not this pure module.

Value queries accept `remaining` in 0–4 and `budget` in 0–2. Observed action
queries require both positive. `current_scores` returns WAIT, BUY and SELL in
that order, using the first exact maximum. A constant prefix returns the same
value for every action and chooses WAIT. The qualification reports all numerical
near ties separately and never drops a disagreement.

## Evidence and scope

The four release-mode unit tests compile the exact runtime module. The small toy
case uses two equally likely states, outcomes −2 and +6 with probabilities
`(1/4, 3/4)` and `(3/4, 1/4)`, costs `1/4` and `1/2`, three slots and two
trades. The independent exact full-history enumeration produced:

| Quantity | Exact value |
| --- | ---: |
| Optimal path utility | 39217/16384 |
| Old mean-Q policy evaluated on actual paths | 149305/65536 |
| Old scalar surrogate | 154347/65536 |

The external exact audit compared 162 action values, 54 decision states and 217
terminal reward paths. The Rust test uses these independent root values; it does
not itself enumerate all 217 paths. `evidence/independent_reference.json` pins
the external audit and source digests without copying private inputs.

The private real-panel vectors use 20 frozen arms, two probability modes and
four costs, for 160 configurations. The fixture SHA-256 is
`ba6cf1fe32d9fbe2494b13edbfc3f624991563349825f2dc3318067898986384`.
`src/main.rs` is an offline fixture driver, not part of the runtime. Its
`serde_json` dependency enables `float_roundtrip` to preserve f64 input values.
`qualify.py` fixes the absolute tolerance at `1e-12` before executing the
binary and refuses inputs with a different hash. The private report retains
every f64 bit pattern and difference, action and selection gap. Only aggregate
results, reproducibility source and hashes are committed.

See `evidence/real_panel_summary_v1.json` for all counts and maximum errors,
`evidence/tie_audit.json` for the separate tie review, and
`evidence/validation.json` for command results and integration boundaries. The
cross-language replay is a numerical agreement check, not a second holdout,
selection decision, independent economic validation or proof of model quality.

## Reproduce

From this directory, with Rust 1.95:

```sh
cargo +1.95.0 test --release --locked
cargo +1.95.0 clippy --all-targets --locked -- -D warnings
cargo +1.95.0 build --release --locked --bin path-utility-vectors
python3 qualify.py --binary target/release/path-utility-vectors \
  --vectors private/vectors.json --private-output private/new-replay.json \
  --summary private/new-summary.json
```

The final command requires the separately retained exact private fixture. No
adapter, ordered probability panel, coefficients or historical row is included
in this repository. The public toy checks are independently runnable without
the private fixture. The qualification is targeted; no whole-workspace release
CI, deployment, trading integration or live behavior verification is implied.
