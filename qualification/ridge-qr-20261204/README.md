# Native ridge QR numerical qualification

This qualification fixes one bounded planner defect: a positive ridge penalty
can disappear when added to the F64 Gram diagonal. The previous Cholesky path
can reject the resulting matrix or return an answer to a rounded system that
has lost the declared penalty. The new unconstrained fallback uses centered
augmented QR, retains the same penalty and anchor, and admits its extra work
under the existing 80 million unit ceiling and 30 second deadline.

The numerical experiment below qualifies isolated production math modules.
The later [whole-service shadow qualification](SHADOW_MCP.md) additionally
builds the complete locked runtime and exercises its real MCP, immutable
artifact and guard paths. Neither experiment is a classification-quality
comparison, a financial-return result, or a production activation. The optional
joint trust-region path is not replaced by an unconstrained answer. It can
still reject ill-conditioned inputs.

## Sources and fixture

- Baseline: `hepta-runtime` commit
  `0d6496483b0119bc8a55ee08779ac4e4d4ec0366`.
- Candidate: the exact production modules recorded in
  `qualification-results.json` under `source_hashes`. This includes the new QR
  code and tests, and unchanged ridge, trust-region, tensor and norm tests.
- Checkpoint SHA256:
  `2efca33c1270f0f38ca8489db93dbc4ca3326111a48700a3014efe792dcc4f74`.
  The HCSN Pen model has 48 frozen features. The fixture uses the first 128
  **training** rows, an explicit bias coordinate, and the first four class
  readout heads. These public PenDigits rows do not use the frozen test set.
- The original head is the proximal anchor, targets are supervised one-hot
  values, and `lambda=1e-16` is a fixed numerical stress setting. It was not
  chosen by test accuracy or claimed to be an appropriate model-quality edit.
- The augmented design has measured condition number about `2.142496e6`.
  The independent reference is NumPy `2.3.5` augmented least squares, without
  forming another Gram matrix. The complete input is `public_pen_fixture.json`.

## Observed results

The baseline and candidate execute the same fixture through the actual native
planner in a thin executable. We compare F64 weights to the independent NumPy
answer and separately inspect represented F32 output.

| Measurement, 128 training rows / 49 coordinates / 4 heads | Baseline | Candidate |
| --- | ---: | ---: |
| Maximum absolute F64 weight error vs NumPy | `0.2202093590` | `1.033258741e-7` |
| Relative L2 F64 weight error vs NumPy | `3.474825451e-5` | `1.611508634e-11` |
| Sum of fitted F64 objectives | `7.53893649559372` | `7.538936495183071` |
| Sum of fitted F32 objectives | `7.5389627686392195` | `7.5389429194262645` |
| Admitted arithmetic budget units | `1,954,668` | `13,248,108` |
| QR fallback outputs | none | `4` |
| Native debug operation seconds, one observed run | `0.020839882` | `0.037093994` |

The fitted objectives are almost equal despite the weight discrepancy. The
result shows improved numerical fidelity to the requested ridge problem; it
does not establish a classification or end-to-end NDU gain. The timings are
single debug runs, not a throughput benchmark. The QR fallback's reported
principal buffer bound is 20,776 bytes per head for this fixture.

Two small regression witnesses identify the failure modes:

1. `X=[[1,1]], y=[[2]], base=[[0,0]], lambda=1e-16`: the baseline exits with a
   positive-definiteness error; the candidate returns approximately `[1,1]`.
2. `X=[[1,1],[0,4e-8]], y=[[5],[1.2e-7]], base=[[0,0]], lambda=1e-20`:
   the baseline **successfully** returns `[2.1428571429,2.8571428571]`; the
   candidate returns `[2.0000062499,2.9999937501]`, agreeing with the stable
   analytic solution. Checking only Cholesky success would miss this defect.

## Validation performed

On an isolated low-priority CPU workspace with Rust `1.95.0`:

- Formatting and formatting check: passed.
- Focused locked math tests: **32 passed, 0 failed, 1 ignored**. Eight new
  regression tests cover both lost-penalty cases, nullspace anchor preservation,
  independent output weights, zero-weight rows, numerical rank refusal,
  shared-work and deadline refusal, exact F32 patch bytes, unchanged fast paths,
  and trust-region non-bypass. The ignored pre-existing test requires its own
  externally supplied actual-head fixture; the public Pen parity here is a
  separate executed experiment.
- Focused `cargo clippy --tests -- -D warnings`: passed.
- Focused debug build and three candidate qualification cases: passed. This
  thin binary has nine unused-function/struct warnings from production artifact
  helpers it does not invoke; these are retained in `focused-tests.stderr`.
- Final native source hashes and harness lock hash match the recorded report.
- A fresh independent NumPy recomputation and exact F32 patch application also
  passed (`independent-check.json`). Its centered least-squares reference has
  maximum absolute difference `1.219e-7` and relative difference `1.913e-11`;
  last-bit differences from the fixture's stored NumPy reference are expected
  for this ill-conditioned problem and are far below the fixed checker limits.
- This focused stage did not run the full repository service gates or owner
  integration. See the separate shadow results for the subsequent complete
  service build and real MCP owner/recovery checks. GitHub Actions provides
  separate exact-head and prospective-merge gates; an in-progress gate is not
  counted as passing.

The harness uses the repository's pinned direct dependency versions and its
own included `Cargo.lock`, not the full service lock. In particular, transitive
dependency resolution is a qualification-harness result. It includes a small
SHA256-syntax shim solely for production tensor-parser tests. It does not start
an MCP server, load a worker, or activate a checkpoint.

Initial offline dependency resolution could not find cached dependencies; the
locked harness was populated online before the final offline tests. An initial
clippy finding in the new right-hand-side initialization was fixed before the
recorded passing run. No failed run is counted as passing.

## Reproduction

From this checkout, choose a new temporary output directory:

```bash
python qualification/ridge-qr-20261204/prepare.py \
  --repo "$PWD" --output /tmp/hepta-ridge-qr-repro
cd /tmp/hepta-ridge-qr-repro
cargo +1.95.0 fmt --all
cargo +1.95.0 fmt --all -- --check
cargo +1.95.0 test --locked -- --nocapture
cargo +1.95.0 clippy --locked --tests -- -D warnings
cargo +1.95.0 build --locked
```

`prepare.py` verifies all qualified production source hashes before copying
them. It creates a focused executable that accepts one planner JSON request on
stdin. With NumPy installed, run the independent public-fixture checker from
the repository qualification directory:

```bash
python check.py \
  --binary /tmp/hepta-ridge-qr-repro/target/debug/hepta-ridge-qr-qualification
```

The checker independently reconstructs augmented least squares and verifies
that applying the exact expected/replacement F32 bytes yields the reported
F32 matrix. It also checks the fixed work ceiling, zero gradient steps and
ineligible-for-production report. The raw baseline/candidate responses are in
`qualification-results.json`; `qualification-summary.json` is a compact
derived view. No binary or private trading data is included.

## Whole-service and deployment evidence

The same Rust production source at commit
`f8fef63c51564386f16c7b07d9b0eda1829a8b04` also built with the repository's full
`Cargo.lock`. Its Linux shadow passed 22 checks over 23 actual MCP requests and
two owned stdio processes. All eight newer native WSP tools were both listed
and successfully invoked. Harmful, zero-gain and preservation-violating edits
were rejected with verified original bytes; valid edits were accepted as
isolated artifacts. A graceful restart retained identical request identities
and recovery receipts.

[SHADOW_MCP.md](SHADOW_MCP.md) gives the complete procedure, source and binary
bindings, checks, and limits. [DEPLOYMENT_AUDIT.md](DEPLOYMENT_AUDIT.md) records
why the current live controller does not yet expose those tools. The shadow
does not replace that controller or demonstrate a live-service migration.

The first exact-head GitHub Actions job ran **2,642 Rust tests successfully**
(44 skipped), then failed the frozen REA mapping consistency check because the
new tool description changed `server.rs` without refreshing the current source
projection. The repair regenerates exactly three fields: that file's byte
count and SHA256, and the aggregate source-manifest digest. Every frozen
catalog, historical observation, operation qualification and parity status is
unchanged. The regenerated mapping check and all 29 mapping regression tests
pass locally. `ci-initial-observation.json` retains the initial failure; later
unexecuted CI gates are not promoted to passing by this repair.
