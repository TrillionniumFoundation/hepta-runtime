# Native neuron weight planning

This research implementation connects a real model reader, a bounded direct
parameter editor, a finite-law NDU compiler and causal settlement replay to the
existing HeptaRuntime Weight Workbench. The runtime route is
`weight_neuron_plan`; its reusable core is `crates/hepta-weight-neuron`.
`weight_neuron_source_forecast` separately evaluates the complete original
source price output, including its immutable v3 calibration profile.

The measured result is negative on the economic target. After correcting an
availability-conditioning defect in the new empirical estimator, all 33 frozen
controller arms still choose waiting on C, F and F_later. C selection retains
the original adapter, changes zero words and fails the strictly positive cash
and utility gate. Reduced raw-head label loss is not an improvement of the
complete deployed predictor or a trading improvement.
The aggregate observations are in `examples/wsp18/evidence/research_summary.json`.

## Executed circuit and edit scope

The input reader streams and hashes every byte of the 643,835,514-byte base
checkpoint, captures its four scorer tensors, checks the complete 9,988-byte
adapter ABI, and binds both to a separately hashed activation/settlement packet.
The native scorer recomputes the 768-by-768 linear layer, its original rank-two
LoRA on the first four outputs, exact-GELU form and final rank-one readout in
F32. Eight independent reduction lanes specify the native dot-product order.
It does not accept caller-supplied candidate logits or analytic logit deltas as
evidence of a successful forward pass.

The main 935-row experiment starts from cached post-LayerNorm Z. The text
encoder, tokenization and LayerNorm remain externally source-bound inputs.
These are raw price-scorer logits and probabilities. The deployed v8 artifact
also declares a `FROZEN_SAME_PRICE_TRAIN_ROWS_CENTERED_BRIER_V3` post-scorer
calibrator. The raw planning route does not apply or refit that profile.
Raw-scorer parity and the reported raw classification metrics must
therefore not be described as complete deployed-forecast parity or quality.
The independent full source-artifact audit gives F NLL 1.51342 and 228/426 hits
for the original v8 after calibration, with every valid F prediction in class 3;
the original raw head has NLL 2.28944 and 17/426 hits. Its frozen profile uses
32 original training rows and model weight 0.0397510467570488. This is a
source-artifact baseline, not a newly fitted B profile:

https://github.com/TrillionniumFoundation/hepta-private-ci/blob/8a797d3fefd39bcc66c867fb4bd6bad4ac86c841/qualification/wsp_semantic_20261214/contract_audit/result.json

The positive affine calibration and a simultaneously transformed B median leave
the frozen research direction partition unchanged in exact real arithmetic.
The actual floating check in `examples/wsp18/evidence/calibration_partition.json`
verifies all 31 by 935 observed rows, with zero flips or threshold ties and a
per-row exact residual/margin certificate. The original adapter also has zero
flips across the actual Torch-F32-softmax/production-apply chain. This preserves
the stated empirical partition on these rows; it does not make the 30 edited
adapters legal owners of the old profile or prove equivalence of deployment
decisions. The audit source is `examples/wsp18/audits/calibration_partition.py`.
An independent 32-row check recomputed raw quotes through the real tokenizer,
encoder, head and LayerNorm, then called the native scorer on the fresh Z.
That check found exact cache reproduction for its sampled frontend outputs,
and native maximum score errors of 1.43e-6 for the original adapter and 3.05e-5
for a predeclared nonzero edit, with no argmax differences. It does not constitute
a native encoder implementation or full-population frontend validation.

The full 935-row independent PyTorch scorer check covers all 31 emitted
adapter images. Maximum logit error is 7.6294e-5; all empirical state partitions
match. One near-tie class argmax differs in one gradient candidate. The score
arithmetic is not claimed to be bitwise identical across reduction kernels.
See `examples/wsp18/evidence/pytorch_scorer.json` and the separately pinned frontend result:

https://github.com/TrillionniumFoundation/hepta-private-ci/blob/d5ce863c3b092bbc9b6be8c39db3f44c5be78426/qualification/wsp_semantic_20261214/signals/checkpoint_chain/result.json

A later independent 32-row physical check used a separately C-selected full
Price-LoRA candidate, including the first layer's A/B factors and final B.
The frozen native scorer agreed with the actual PyTorch RowLoRALinear model to
1.3733e-4 maximum raw-logit error, with no class argmax differences. The four
intended first-GELU channels changed, while the other 764 were exactly unchanged;
restoring only the final B changed all 32 candidate class choices. This check
starts from the previously recomputed fresh Z and retains the original guard.
It does not extend the frozen planner menu, rerun the encoder, or establish
post-calibrator forecast parity:

https://github.com/TrillionniumFoundation/hepta-private-ci/blob/715ee958da2c50e6646cd1942d6ef3d372354862/qualification/wsp_semantic_20261214/fullridge/price_lora_physical_result.json

## Original source v3 forecast

`weight_neuron_source_forecast` accepts the same pinned base, original adapter
and post-LayerNorm panel, plus `source_forecast.metadata` for the original
candidate.json and `source_forecast.profile` for its v3 profile JSON. Every input
uses the same confined path or verified artifact contract. The native operation
checks the profile's original numeric spellings and canonical identity, the
metadata/profile agreement, original adapter binding, training cutoff, 16..32
unique row receipts, counts and raw-probability receipt digest. It does not
loosen that production schema, reconstruct an unrecorded training history or
implicitly refit the profile. The independently audited source has 32 rows.

The execution order is native F32 scorer, F32 softmax, then the original v3
F64 transformation. For positive lambda, it normalizes the input probabilities,
computes `q = prior - lambda * mean_training_raw + lambda * p`, and normalizes
the result. There is no clipping or probability floor. For lambda zero it
returns the exact stored prior. The implementation matches the observed
CPython 3.14 compensated summation used by the pinned deployment.

On the 935 fixed original rows, the native profile apply is bitwise equal to
all 6,545 production-Python outputs when both receive the same Torch-F32
probabilities. Including the native scorer and its own F32 softmax gives maximum
calibrated-probability error 1.69360227e-8 against the full source reference,
with zero argmax or median-partition differences. The CLI proof and actual MCP
receipt bind the same complete core-source digest. The complete forecast starts
from source-bound cached Z; no native encoder implementation is claimed.
The public aggregate evidence is `native_v3_parity.json`, `source_forecast.json`
and `mcp_source_forecast.json` under `examples/wsp18/evidence`.

Planning remains explicitly `scorer_output_kind: raw`. Asking that route for
`deployed_v8` is rejected rather than returning raw metrics under that name.
An optional source profile on a raw plan is a stale-dependency commitment only:
a changed adapter cannot inherit it. The dedicated source operation returns
`scorer_output_kind: deployed_v8`, creates no edit, performs no refit, and keeps
`production_eligible: false`. The 31 candidate images and 33-controller economic
menu remain frozen. Research scalar or probability-transport calibrators fitted
to other rows belong to separate studies and are not source v3 replacements.

## Direct edit and its gradient comparison

The implemented optimizer performs seven-class **mean prior calibration**.
For labelled training rows only, it averages the seven hidden marker vectors,
centers their class means to form M, and centers the original mean scores m.
For fixed smoothing alpha it targets centered log class counts:

```
d = center(log(count_B + alpha)) - center(m)
minimize 0.5 * ||M delta - d||^2, subject to ||delta||_2 <= radius
delta(rho) = M^T (M M^T + rho I)^(-1) d
```

A seven-dimensional Cholesky solve and a deterministic scalar search enforce
the norm budget. A small positive ridge resolves the centered null direction.
The actual quantized F32 adapter is checked against the budget after converting
the effective readout delta into its A factor. Fifteen fixed smoothing/radius
combinations are compared with 4,096 projected-gradient steps on exactly the
same objective and budgets. No individual state-label association enters this
mean objective. These results do not establish general state repair, arbitrary
weight interpretation, or a full-model optimum.

The C-selected raw-head classification candidates give F NLL 1.80959 (direct) and
1.80966 (gradient), versus 2.28944 for the original scorer. The fixed B histogram
baseline is better at 1.30433. Economic selection is separate and chooses the
original adapter. Solver timings are only components of the combined workflow;
they are not paired end-to-end training/edit speedups.

## Conditional law, credit and compiled continuation

The finite model uses four actionable cells per quarter: score expectation
relative to its B median crossed with spread relative to its B median. Cell 4
means no current input and forces waiting. Two additional frozen arms use a
past-only tau=600 drift coordinate or an unconditional cell. All law fitting
uses B; C selects from the declared menu; F and F_later are evaluations only.

Every atom retains the joint `(gross, cost, genuine quote gap, next cell)`.
An eight-pseudocount prior pools origins with matching input availability.
This matters: the earlier implementation incorrectly mixed structural
no-input origins into available-cell priors. The corrected version excludes
those origins while retaining genuine missing settlement quotes and transitions
into a missing next observation. The regression test distinguishes all three.
The earlier all-wait result is an estimator-design diagnostic, not evidence of
a defect in the production model.

Each independent hourly episode has four decision slots and two exercise rights,
K=4 and gamma=15/16. Its terminal continuation is zero. Daily utility is an
arithmetic sum of those per-episode NDU values; it does not nest NDU across
episodes or carry credit across the complete evaluation period. The compiler
solves the declared finite episode objective, not a global cross-episode
wealth/control problem.
After the first settled instant a at slot s, continuation retains a explicitly.
For a current slot t and cell c:

```
Q_wait(a) = E[W(s,t+1,next_cell,a)]
Q_side(a) = E[clip(a + gamma^(t-s) * clip(side*gross-cost-fee))]
W(s,t,c,a) = max(Q_wait(a), Q_call(a), Q_put(a))
```

The first exercise integrates its payment and next observation jointly.
Waiting before the first exercise discounts the next first-right value.
All expectations use the frozen conditional law, rather than the realized
future path. The finite continuous piecewise-linear functions are compiled to
`bias + slope*a + sum(weight*ReLU(a-knot))`; the action evaluator executes the
exported coefficients with actual F32 subtraction, multiplication and addition.
Independent Fraction arithmetic checks every exported segment and relevant
intersection, not just a chosen grid. The corrected raw and preclipped audit
bundles cover six model exports and 95,978 complete-domain check points, with
all exact initial values zero. The default-model retrospective diagnostic also
reproduces 808 day/state/action aggregate groups within 5.59e-15. These
aggregates are in `examples/wsp18/evidence/fraction_compiler.json`; the original
private atoms and fine-grained traces are excluded. A coefficient-rounding estimate exposed
by the Rust core is not the complete forward-error bound; the independent
verification includes input and arithmetic rounding as well.

The objective enum makes the cash interface explicit:

| Contract | Meaning |
| --- | --- |
| `preclipped_cash_instant` | Explicitly clip cash to [-4,4] before the bounded-instant recursion. Default. |
| `bounded_instant` | Reject any out-of-range instant. No implicit conversion. |
| `raw_cash_before_outer_clip` | Preserve an unbounded first cash value until the outer clip. Historical research extension. |

The existing hepta-ndu recursion requires bounded instants. The raw research
extension is not presented as that implementation's native input contract.
The replay also checks ties-to-even Q32 settlement for eligible bounded paths.

First exercise and second exercise use distinct Call/Put cash semantics.
The unrelated ACT/ESCALATE adapter is not relabelled as a trading head. The
production Price task predicts a future MID-price interval, not a trading return
or an already-settled-credit value. The need to preserve credit in the new NDU
controller is not itself a defect in that Price task or its fixed input fields.
The compiled continuation can change its optimal action with settled credit;
the corrected raw model has this dependence in 24 of its 30 continuation panels.
Its initial policy nevertheless never enters those states.

## Module-level coverage

| Requested component | Implemented boundary and remaining limitation |
| --- | --- |
| State representation | Recompute the real scorer and its fixed cell readout; compare fixed past-drift and unconditional states. Upstream encoder weights are frozen. |
| First-Passage / Reset | Preserve chronological observations, missing-input state and completed first exercise. No arbitrary internal First-Passage/Reset weight repair is claimed. |
| Call / Put | Use signed gross cash with common nonnegative costs and joint next-state atoms; retain separate actions throughout replay. |
| Belief | Use a B-only finite conditional law plus a fixed past-drift comparison. This is not a complete learned latent belief-state model. |
| Continuation Q | Compile the full settled-credit function into hinge weights and independently verify its continuous domain. |
| NDU control | Evaluate the declared two-right finite objective, causal execution and cash/utility stress gate. No held-out positive-return policy was found. |

## Workbench ownership and reversible execution

`src/mcp/weight_neuron.rs` uses the existing descriptor-confined workspace reader
or verified weight artifact registry. Raw paths into runtime state are refused;
an artifact ID must use the existing artifact reader. Complete hashes, file
identity before and after capture, explicit clocks and the adapter ABI bind the
input. Async I/O stays in Tokio, while the pure numerical operation runs in
`spawn_blocking` under a single-operation semaphore.

Each proposed A-factor change becomes a compare-before-write tape. The native
HIA exchange kernel applies it to an owned copy. The complete scorer recomputes
the edited image, and the inverse tape must restore every byte after either
success, a returned evaluation error or an unwinding evaluator. Source files
are not opened for writing. The selected proposal returns the existing
`ExactElementEdit` representation and complete source/candidate hashes.

The result receipt binds core source text, full base and adapter identities,
activation payload, finite law, compiled hinge weights, candidate tape, C choice,
action and settlement roots, and all three HIA source/object identities. The
MCP wrapper adds its own route source, root Cargo manifest and lock digests.
It returns `production_eligible: false`; planning is not deployment approval.
The default response contains bounded summaries. Full selected audit inclusion
is optional and still subject to the runtime transport cap.

Example model-facing request, with real complete hashes supplied by the caller:

```json
{
  "base": {"kind":"path","path":"/controlled/base.safetensors","expected_sha256":"<64 lowercase hex>"},
  "adapter": {"kind":"path","path":"/controlled/adapter.safetensors","expected_sha256":"<64 lowercase hex>"},
  "panel": {"kind":"path","path":"/controlled/panel.bin","expected_sha256":"<64 lowercase hex>"},
  "objective":"preclipped_cash_instant",
  "include_audit":false
}
```

## Acceptance, gaps and diagnostics

The C selection uses the worst of three delays and four fees, followed by the
worst deletion of at most two dates, requiring both positive cash and positive
nested utility. Unknown executed cash makes that candidate ineligible; it is
never replaced by -4 basis points. Missing-price utility remains an interval.
Separate HIA kernels check stable candidate choice and exact integer deletion
witnesses for the fee endpoints; the Rust replay checks the complete declared
12-scenario menu.

The on-policy ledger telescopes compiler gap plus model residual to initial
model value minus realized utility. A waiting policy can make that ledger
identically zero while its trade-value model is wrong. Therefore the report
also records frozen first-action Call/Put residuals on held-out observations,
with intervals for missing settlements. Those are retrospective diagnostics
under a passive-price/no-market-impact assumption and never select weights.

## Separate global NDU fixture across resets

`examples/wsp18/global_reset` compiles a synthetic controller whose NDU history
continues across budget resets. It uses a two-threshold sufficient preference
state and exact per-node integer scales. Three direct HIA machine functions
match every node on all 36,856 supported preference pairs, while an independent
rational polygon comparison proves the corresponding continuous functions on
902 regions. The complete source-to-oracle reproduction and its limitations
are in that fixture's README and evidence directory.

In its legal bounded-instant counterexample, preserving settled preference
changes the post-reset action between Put, Call and waiting. Global NDU improves
by exactly 2611/24000 over independently optimizing the episodes, while expected
cash is lower. This is a synthetic control-correctness result. It does not alter
the real 33-arm selector, implement a native upstream encoder, or identify a
profitable real cross-hour joint law. The separate B adjacency audit found 68
genuinely adjacent hourly boundaries, only 37 with both input and settlement at
the nominal delay, and one 50-hour gap; those counts are not a fitted transition
model.

## Build, reproducibility and validation scope

The main integration starts at runtime commit
`8da8ca25a59c186c155d9456ae17bd3836e53dd5`, with Rust 1.95.0 and nextest 0.9.137.
The new path dependency is selected only for Linux x86_64 GNU. Other targets
retain a buildable route that returns an explicit unsupported result; actual
cross-platform compilation is not claimed without a separate gate.

Normal Cargo builds hash-check and decode the small ELF hex files, then form a
static archive. Their complete HIA sources, compiler commit, target ISA and 65
compiler input Git blobs are included. `compile.py PINNED_HEPTA_CHECKOUT`
rebuilds all three objects and requires byte identity and direct-machine-code
claims without fallback. This reconstruction was executed locally; the receipt
is in `examples/wsp18/evidence/hia_rebuild.json`.

```sh
cargo +1.95.0 check --locked --all-targets --all-features
cargo +1.95.0 check --locked --all-targets --no-default-features
cargo +1.95.0 clippy --locked --all-targets --all-features -- -D warnings
cargo +1.95.0 nextest run --locked --all-targets --all-features --test-threads 1 --retries 0 --no-fail-fast
python3 -B examples/wsp18/synthetic_mcp.py --binary target/debug/hepta-runtime --work /tmp/wsp18-owned-fixture
```

The branch-only `wsp18-native.yml` adds both feature configurations, reusable
core tests, the actual stdio JSON-RPC fixture and exact HIA reconstruction. It
does not publish releases or access a private checkpoint. The separate private
protocol driver exercises the real frozen source bundle, incorrect source
identity, future clock, invalid adapter ABI and a failure after candidate
previews, then rechecks source hashes. Passing the synthetic fixture cannot
substitute for the private checkpoint RPC result. The real frozen bundle passed its
actual stdio invocation in 2.675 seconds, followed by all four expected refusal
cases and unchanged complete source hashes; its temporary server closed.
`examples/wsp18/evidence/mcp_protocol.json` binds the tested binary and receipt;
`examples/wsp18/evidence/mcp_plan_binding.json` independently matches the published
manifest, lock and route bytes. The default real response measured 108,246 bytes.

The later source-v3 revision passed 11 actual JSON-RPC cases on both a public
synthetic bundle and the private original checkpoint. These cover bound source
forecast execution, refusal of a deployed-output request on raw planning,
changed-adapter profile inheritance, a changed training cutoff and an invalid
33-row profile, alongside the earlier source/clock/ABI/late-failure cases.
Source files remain unchanged and the temporary servers close. Both feature
configurations pass all-target check and Clippy, nine core release tests pass,
and the actual runtime route's targeted nextest passes. These local results
are in `source_forecast_gates.json`; the new revision's whole-suite CI result
must be read at its exact commit.

The preceding frozen native revision `6172ae83979017cc1513d21006acb738bdfd9f52`
has a completed independent CI run: 2,760 all-feature tests and 2,715
no-default-feature tests pass, with the pre-existing 46 and 34 skips. That run
also passes formatting, both all-target checks and Clippy, the actual synthetic
MCP entry, core tests and byte-exact reconstruction of all three HIA objects.
The global fixture at `4a34a00fd9e16e8b2c43f40b2124c79d714075bc` separately
passes its complete continuous-domain and machine replay CI. These successes
supersede the earlier local temporary-filesystem quota and path-length failures;
those attempts remain recorded in `validation.json` rather than being erased.

Adding the path dependency changes the root Cargo manifest, which participates
in existing weight-guard journal identity. This research change does not migrate
or requalify historical journals and is not a production rollout. Exact gate
outcomes belong to the corresponding CI commit and generated evidence, rather
than to this list of commands.

Private quotes, activations, model tensors, per-state empirical atoms and
per-date traces are excluded from the public research package. Only code,
rebuild inputs, aggregate observations and object identities are published.
