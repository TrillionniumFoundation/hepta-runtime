# Native ACT confidence-cube qualification

This is a distinct conditional verification profile on the PR304 source base
`e2fd68d325ceb783010cfc66ba0e7e74c3c185d7`. It does not enlarge the claims of
the existing exact-real or fixed-H factor-F32 profiles.

The native program reads the SHA-bound ACT head, current and original adapters,
42 complete retained feature tensors, and the reviewed source witnesses. It
reconstructs the first-layer affine terms itself. Caller-supplied norms, hidden
boxes, margins or predictions are not admitted as proof inputs.

The registered domain fixes pooled768, W1, b1 and k=7. It quantifies over all
three confidence coordinates in `[0,B]`, for both `B=1` and `B=2`, allowing
activation gates to change. Both original and current stored-word matrix balls
are reported. The two registered whole-interval activation-error conditions
are 0 and 1. The proof uses the explicit bounded RNE32 expression profile;
opaque backend conformance, a uniform GELU error for an actual library, and
equivalence to the historical F64 norm-report filter remain unproved.

## Completed fixed qualification

One actual native proof processed all 42 retained development rows, all four
cube/error profiles and both centers: 336 conditional margins were positive.
The worst remaining margins across both centers were:

| Cube upper B | Activation-error condition | Minimum remaining margin |
|---|---:|---:|
| 1 | 0 | 2451.622354255144 |
| 1 | 1 | 2439.777073711356 |
| 2 | 0 | 2451.4970427638154 |
| 2 | 1 | 2439.6517614707527 |

The verifier compared 196,584 exact rational values and 256 RNE32 parameter
words against the previously completed independent Python reference. These
include every affine term, preactivation interval, stored first-layer error,
hidden box, center constant and reported row bound. This comparison consumes
saved reference evidence; it does not repeat the Python W1 reconstruction.

All 12 fixed admission controls rejected as registered: unknown teacher input,
source and request identity changes, duplicate feature, wrong k, nonfinite
feature/factor, unsupported dyadic precision, coordinate cap, wrong rank, and
stored-product overflow. These inputs are temporary refusal probes; they are
not candidate model edits. Their whole input identities and complete output
identities are retained in `ACTUAL_RESULT.json`.

The actual proof did 8,268,288 exact fixed W1/input products, 21,504 cube unit
bounds and 43,008 hidden boxes. There were zero new neural, GELU, backbone,
gradient, optimizer, graph-DP or world-generation calls. The retained rows are
development evidence, not an independent holdout or evidence of model quality
improvement. A positive certificate here excludes the named class of edits
conditionally; it does not claim arbitrary Laya edits are impossible.

## Complete costs and failures

The actual proof child used 0.391597 CPU seconds and 0.421933 wall seconds.
Including all 12 refusals, waited child CPU was 0.671026 seconds. Whole-owner
CPU, including parsing, exact comparisons, refusal construction and hashing,
was 1.510295 seconds: 2.181321 combined CPU seconds and 2.264981 wall seconds.
All children were reaped, the final aggregate budget gate passed, and no
attempt was automatically repeated. Small final receipt serialization and
exit are excluded as stated in the frozen protocol; packaging and transport
are separate work.

Build attempt 1 failed at the JSON macro expansion limit (10.617848 combined
CPU seconds). The isolated fix sets `recursion_limit = "256"`; it changes no
arithmetic limit. Attempt 2 passed all 27 tests in both feature configurations
but failed Clippy on two indexed loops (6.323538 CPU seconds). Attempt 3 changed
only those loops to enumeration and passed formatting, 27 tests in each
configuration, Clippy with `-D warnings` in both, and release build
(22.387526 CPU seconds). All three build costs total 39.328912 CPU seconds;
builds plus actual qualification total 41.510233 CPU seconds. No failed build
has been relabeled as a successful qualification.

## Identities and replay boundary

- Named source manifest: `03cb8f884d69812fefa54b9f5af5e8667a47f698e4a3698922bed884273f5c97`.
- Executed ELF: `e007461d989402e2deeb77738616aba21143efc0f19cef23f5a9954890eada82`.
- Frozen actual request: `4a26b0bd8d36c1a63717f8d9a337d64ad6d87a307eb16bfde8fb985f7be70bb4`.
- Complete native stdout: `f5f04742d1f55eeb90aa18dbd55d8be06123f104d185211a1d1c1fa371d8b27a`.
- Exact parity/owner result: `245169cc173d292c29a73b667480aa2f140e84de21af9095ea24933b46ccb0f1`.
- Pre-execution private inputs ZIP: `a44cc038646f688fe733e1c30651636997425f03f73747e0436497a9b845d23b`.
- Complete private result/ELF/source archive: `159effdf5dd3166af4c7c26b4911b89de716943cf07544641a93eb2b654f4712`.

The committed owner, parity program, protocol and receipts are exact text
artifacts. Private weights, feature tensors and complete derived traces are
not included in this repository. Actual replay requires the original pinned
private input bundle and qualified executable. Unit tests are manufactured
controls and do not stand in for those actual inputs.

This crate remains standalone. No production pointer, installed service,
broker, MCP deployment or live model is changed by this contribution.
