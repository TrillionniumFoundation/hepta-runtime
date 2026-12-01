# Registered fixed-B fused-tanh/exp235 profile v2 — source draft

Status: **FORMATTED / NOT COMPILED / R2 SAME FIVE CONTROLS FROZEN, NOT RUN**. This branch is stacked
on PR259 at `e1f7a4071de995290ab890af62d7127282ee7f5f`. It does not deploy,
merge, call an original checkpoint, generate a private graph, or rerun an old
attempt. The phase-gated official preparation workflow first formats source only; a
separate frozen commit and branch are required before any compilation or
control execution. It does not run original checkpoints.

## Problem and exact boundary

PR255's exp primitive, PR256's raw4-to19-word terminal library and PR259's
retained comparison are independent qualification consumers. The registered
PR251 pipeline still uses the old complete-graph readout's host `f64::exp`.
Passing a retained-row comparison does not change that call site.

After the initial terminal-only draft, the parent review requested one explicit
v2 containing both the original qualified fused tanh and the new terminal library.
That draft was not committed or executed. The new explicit wire profile is
`renewal_gen0_fixed_b147_fused_tanh_exp235_trial_v2`.
The old `renewal_gen0_fixed_b147_native_trial_v1` remains a separate version.
The input still contains only a retained, owner-authenticated original capsule
and a prepared attempt ID. There is no caller H, raw4, action, matrix, target,
candidate or certificate input.

The local terminal evidence is now real: PR260 at
`c329c1ea69fb191e1d6aba8f44076cd93f29c6dd`,
`qualification/renewal_exp235_owned_20261130/evidence/actual_20261201/RESULT.original.json`
(5820 bytes, SHA256
`84f9a38111194358a2c9145e3ba3d077d1bcc76a25d0f31e2ffc4f5e93dd9e0f`)
reports one retained 2157-row comparison: all 40983 stage words and 12942
six-score words match. It executes no H/head/graph/DP. It is evidence about
that retained input, not qualification of this new registered source route.

## Arithmetic call path

1. The existing registered authority authenticates the original three-member
   source capsule and retains the once-only claim.
2. V2 selects the new typed graph profile before any encoder work. The same
   terminal library checks RN, gradual underflow, DAZ off and masked floating
   exceptions. Refusal does not fall back to host exp.
3. The original mass/bank features, separate products and fixed
   pairwise85/pairwise49 sums remain unchanged. Only the selected nonlinearity
   uses the byte-identical qualified tanh evaluator's fused result. Its complete
   unfused diagnostic is still executed, made observable and counted; there is
   no new fused-only rewrite. Nonfinite preactivation is a v2 refusal.
4. The four internally computed F64 words enter the existing private
   `RawRow` constructor and the existing `trace` function. The complete
   six-score vector is copied from trace words 13 through 18. No sigmoid,
   reciprocal, CALL or PUT arithmetic is duplicated in the consumer.
5. The v2 node also retains the four already computed `u64` raw words as
   `raw4_f64_le_words`, and the identity commits their node-order concatenation
   of little-endian bytes as `raw4_f64_le_sha256`. This observation adds no
   second head call and never inverts the terminal scores. V1 omits both optional
   fields; the graph ledger records `raw4_words_retained = 4 * decision_nodes`
   for a successful v2 graph and zero for v1.
6. The exact envelope, fixed-B policy cell, stored196 checker and initial
   attainment consume this same opaque graph. The cell forbids mixing graph
   profiles within a cohort; attainment rehashes the selected graph profile.
   Stored checking continues to recompute only Q147 and to reuse the fixed
   terminal columns from this graph.
7. The typed candidate reaches the existing canonical-gzip/radius and
   mandatory complete-original inverse. Belief49 and all nonhead fields are
   still protected.

`Engine::score` and the legacy semantic replay route retain their prior
arithmetic. This patch does not silently change them. It also leaves the
legacy complete-graph host-tanh and terminal branches unchanged.

The terminal crate gains only `admitted_mxcsr()`, a read-only accessor to its
existing mode gate. The existing `RawRow`, `trace`, exp implementation and
constants are not rewritten.

## Versioned attempts and recovery

| Concern | v1 | v2 |
| --- | --- | --- |
| Method | original `renewal-gen0-fixed-b147-certified-candidate-v1` | `renewal-gen0-fixed-b147-fused-tanh-exp235-certified-candidate-v2` |
| Nonlinearities | existing host tanh/exp | qualified fused tanh plus existing exp235 trace library |
| Semantic budget | original semantic JSON unchanged | new method, graph profile and fixed nonlinear-operator contract |
| Full source commitment | original recorded scope | new complete numeric source commitment in claim, execution, certificate and graph |
| Recovery | original claim/intent and reserved inverse | original v2 claim/intent and reserved inverse |

The source commitment is deliberately **not a budget-refreshing build hash**.
The new method has a distinct attempt ID, but rebuilding or changing owner,
session or policy cannot turn an already charged v2 source/method into a fresh
attempt. An existing directory always takes the original reconcile path.

An API recovery request must select the version actually stored in the claim.
Internal reconciliation derives the version from that authenticated claim.
Both versions preserve the original owner/policy checks and the same
semantic-ID equality. A v2 request cannot execute, relabel or recover a v1
attempt through the v2 route.

Cold validation checks the retained version and the format/scope of its source
commitment. It does not demand that a historical commitment equal a later
build's current source hash: doing so could disable a valid original inverse.
The trusted private retained journal and complete intent/evidence byte hashes
remain the custody boundary. JSON supplied by a caller is not a constructor
for the typed candidate.

Mandatory inverse is still performed before checking the optional saved
certificate. Missing or damaged optional proof does not invoke a compiler,
replace an old source commitment, or suppress an authenticated inverse.

## Dependency and source closure

The root and exact-envelope Cargo manifests both gain the same two local
dependencies: `hepta-numpy-tanh-compat` and `hepta-renewal-exp235-terminal`.
The root and five affected standalone lockfiles include tanh, terminal and exp
local packages. There is no new external library or resolver version change.

V2's graph source hash commits to its prior source bodies plus a length-framed
numeric-source digest. That digest covers twelve complete sources/manifests:
semantic lib, complete graph, numeric dispatch, terminal lib/manifest,
exp lib/constants/manifest, tanh lib/coefficients/manifest, and the
exact-envelope dependency manifest.
The registered implementation commitment separately retains the root manifest
and lock. The commitment declares **source bodies**, not a compiled ELF,
dynamic library closure, observed dispatch or floating-point trace.

Adding a root dependency changes the compiled root build identity. This draft
does not migrate unrelated generic weight-guard identities or reinterpret old
historical evidence.

## Verbatim tanh source reuse and work

Seven original crate/support files are imported from
`6b745ce47d78684abf41817ded33efe4a496620e`,
`qualification/renewal_numpy_tanh_compat_20261129`: the Cargo manifest/lock,
lib, coefficients, sibling tests, bounded CLI and NumPy licence. The arithmetic
lib is 3319 bytes /
`319e3f154259144353f92a7d8e90eeaa3967bb3b9a9092c3b1a0e6fe9f3efdb0`;
the coefficients are 6878 bytes /
`930241538524b1585ee33c9ca25b3ae0463256e6e90cff66ffcd52437484c938`.
They are copied exactly, including attribution. Their old tests are not rerun
as part of the four new interface controls.

The earlier FMA source route is at
`338a3caaf596e80c5c60a347984f9b388184bc53`,
`qualification/renewal_fma_graph_20261130/src/semantic/complete_graph.rs`.
This patch uses its same selected `evaluate_finite(z).fused` operator, but
propagates nonfinite-input refusal directly instead of turning it into a NaN
for a later finite gate.

Each successful v2 encoder row performs 48 original evaluator calls. Each call
performs 16 fused FMA steps and 16 separately rounded multiply/add diagnostic
steps. The graph ledger records attempted/returned calls and both returned
operation counts; discarded diagnostic work is kept observable with
`black_box(record.unfused)`. A failed graph that does not return retains the
existing outer unknown-inner-work status; absence of its ledger is not zero
cost. Existing CPU/wall and node limits are unchanged.

## Minimal remaining qualification

The four new public controls and one directly affected existing v1 inverse
regression are named in `CONTROL_PLAN.json`. They exercise the actual readout,
wire/semantic path and retained inverse, without an original checkpoint,
teacher, solver, private model or original data.

The new readout fixture does not claim a public host-exp counterexample.
It compares the real consumer's six words with the unique trace library,
checks the selected fused tanh result and its live connection to a nonzero
readout weight, retains v1 arithmetic, and separately checks early mode refusal
through the real graph entry. The unchanged primitive and
retained2157 comparisons are not rerun by this draft.

Before this can be called compiled or qualified, the official Rust toolchain
must format/check the changed root and standalone crates, build the actual
root dependency closure, and run the selected controls. Full normal runtime
gates remain required before merge/deployment. Official formatting has completed once; root compilation and control results
are not claimed here.

## Explicitly still open

- Generated state identity and all hidden/raw4 words against each original
  NumPy checkpoint.
- A new source-bound generated-H/raw4 comparison after the selected fused tanh;
  reuse of the old evaluator and its earlier qualification is not that comparison.
- The complete five-parent original NumPy gate. Historical strict 0/5 is
  unchanged; retained-terminal 5/5 is a distinct measurement.
- Real registered v2 owner execution, whole-byte readback and inverse.
- Independent task quality, multiworld/fresh NDU, global Q147 optimality and
  production adoption. All corresponding authority flags remain false.

## Official execution stages

`run_official.py` verifies the exact checkout and all frozen source pins, then
records each tool-install, format, build/test command with its full output,
exit, waited-child CPU and wall time. An interrupted test stage keeps the
executed count unknown until its complete libtest summary is present. Formatter
output and complete source diffs are retained before any code is adopted.

The format job has a ten-minute outer limit and runs no compiler or control.
Its source result must be read back and committed before the independent
control phase is frozen. The control job has a fifty-minute outer limit,
single-job compilation, one 1800-second Cargo compilation, then five separate exact-test processes
with 120 seconds each, one test thread and zero retries. The root test binary is built with all features;
only the four new tests and one directly affected v1 inverse execute. Test
symbols are omitted to preserve the existing executable-size boundary, while
assertions remain enabled. Normal full merge/release gates are not replaced.

### Actual formatter readback

Run `46550084728`, job `142310843490` completed successfully for source
`5c496902c16aacc7956c414d6b93aebb6a28b1fc`. Nine Rust files changed only by
rustfmt layout, braces, import order and trailing commas. The complete original
log, result, source inventory and diff are retained in `evidence/format_r1/`.
There were zero compilations or controls. The 180446-byte artifact's complete
SHA is `f7184cfc3c70aaef6e35b5498312f07be201a6ba36686b5dfd6835293481fbc7`.

The uploader's default hidden-directory filtering omitted one unchanged
workflow file. The first local readback failed on that missing path and is
retained by hash in provenance. The second readback verified all 46 ZIP members
and 33 returned source files, then separately authenticated the unchanged
workflow's original Git bytes against the emitted FILES inventory and the
no-change result. It did not invent an archive member or rerun formatting.
Future uploads explicitly include hidden files.

### R1 setup failure and R2 execution-only revision

The first focused job, run `46551524511` / job `142315839675`, failed while
installing nextest from source. It reached the unchanged 360-second setup cap:
317.726555 seconds of waited-child CPU for that command, and 326.112617 seconds
for all waited children in the measured script prefix. Driver CPU was
0.393790075 seconds and script wall prefix 368.734746892 seconds. The direct
child was reaped, but its process group remained live at the wrapper check;
the wrapper issued group cleanup and required the official runner cleanup.
The latter completed as an official job step, but the wrapper does not prove
or charge its entire tail. Unknown tail cost is not zero.

No root compilation or selected test ran. The full original log, all eleven
artifact files, original ZIP and independent CRC/SHA readback are retained in
`evidence/controls_r1_failure/`. The source workspace diff was empty. This is
an installation failure, not a result of any numeric or inverse control.

R2 changes only the execution wrapper and its declared plan. All mathematical
and test source bytes remain those of `629fff589d143fd9aa0a1b5cbe2d4f163ea701ae`.
It does not install nextest. Cargo compiles the actual all-feature root library
test binary once with `--no-run --message-format=json`. The wrapper authenticates
the complete emitted ELF, verifies that the five frozen full test names each
occur once, and invokes that ELF separately for each name with `--exact`.
Each process has `--test-threads 1` and no retry. A completed assertion failure
is preserved while the remaining independent declared tests can continue;
unknown summary, timeout or unknown cleanup stops the wrapper. The ELF hash is
rechecked before each control and after the set. Its bytes are authenticated
on the official runner; it is not claimed to be independently downloaded.
The complete per-process stdout, stderr, return status and waited CPU/wall
remain in the artifact. No old numerical qualification or original model is
executed by this revision. Formatting is checked, not rerun as a mutation.

## R2: exact public controls completed

The separate R2 run `46554388207`, job `142325653734`, on source
`c90ac5460b7f9113f0544e42e14dc134cbeea15b` completed successfully. Its single
root all-feature library build produced the test executable, then each of the
four new controls and the affected v1 inverse regression ran once as a separate
exact-name process with one thread. All five passed, all five direct children
were reaped, and the wrapper observed no remaining command process groups.
The complete official log and 27-member artifact were independently read back;
full member CRC, bytes, SHA256, exact coverage and unchanged source were checked.
See `evidence/controls_r2_success/PROVENANCE.json` and
`CONTROL_READBACK.json`, with the original ZIP and command receipt.

The official test executable was hashed at 132641512 bytes and
`d67b32d85b8377ec089f67dc9cc20bdfb07323373b5410cdbc6595af7acf553b`;
it was not independently downloaded and is not the root MCP executable.
Build CPU was 1053.214454 seconds. All waited command CPU was 1063.732249
seconds, driver CPU 1.849484069 seconds, and script wall time through the
pre-receipt checkpoint was 1064.926178707 seconds. Command costs are included;
final encoding, upload and official cleanup tail CPU remain outside that interval.
The five test processes together used about 0.1084 CPU seconds. No original
checkpoint, private graph, model call or DP was executed. The prior R1 setup
failure and its nonzero cost and unknown cleanup tail remain unchanged.

This closes the public wiring/inverse qualification for the frozen source. It
does not assert original generated-graph parity, a completed v2 registered
transaction, NDU improvement, financial return, adoption, or deployment.
