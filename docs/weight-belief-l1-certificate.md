# Exact Belief-49 L1 gap certificate

The `weight_belief_l1_certificate` primitive verifies a supplied, frozen continuous LP and the exact displacement between a serialized binary64 candidate and its anchor. It checks primal feasibility and returns a certified lower bound and candidate suboptimality bound using bounded integer arithmetic. An agent can use this result when assessing a proposed weight edit before a separate parameter transaction.

The public entry point is `hepta_runtime::mcp::weight_belief_l1_certificate::verify(raw, expected_request_sha256)`. The example uses that public crate module. This addition does not register an MCP tool or change an owner, dispatcher, broker permission, or model pointer.

## Supplied problem and exact calculation

The fixed profile has 49 displacement coordinates, between 1 and 2,048 constraints, coefficient magnitudes at most 1, a displacement Linf budget of 16, and an L1 budget of 128. Candidate and anchor coordinate magnitudes are limited to 1,000,000. Every finite binary64 word is decoded as an integer multiple of 2^-1074. Candidate minus anchor is calculated as an exact integer difference, including subnormals.

Every primal row is checked against its original rational right side by integer cross multiplication. A right side has canonical signed hexadecimal numerator and positive hexadecimal denominator, each limited to 4,096 bits, with magnitude at most 1,000,000. An upward 128-bit dyadic ceiling is used only for the dual objective.

The supplied nonnegative numerical multipliers are scaled by the exact value `q = max(1, ||A^T lambda_raw||_infinity)`. Negative multipliers are rejected. The scaled multiplier has adjoint infinity norm at most 1. If `b_plus >= b`, weak duality gives the valid lower bound `L = -lambda^T b_plus <= ||candidate - anchor||_1`. The candidate L1 value `U` therefore supplies the rigorous gap bound `U - L`. A negative lower bound is valid and is preserved.

The box and L1 feasibility checks are separate primal requirements. The dual lower bound is allowed to ignore those extra restrictions: doing so weakens the lower bound and preserves its validity. No new dual is fitted, clipped, or optimized during verification.

## Bounded interface

The request contains packed little-endian hexadecimal binary64 words, rational right sides, the fixed profile, a row count, and declared source digests. It contains no path, authority token, budget override, or instruction to run a model. The expected raw request SHA-256 is supplied separately by the caller. Declared source digests are returned as declarations; authenticating their external custody remains a caller responsibility.

The implementation checks the 8 MiB input limit before JSON decoding, rejects unknown fields and trailing JSON, bounds intermediate integers at 8,192 bits, limits counted scalar products to 200,704, and uses a cooperative 10-second deadline. It emits at most 64 KiB of JSON. Exact numerical outputs use a signed hexadecimal numerator, a binary exponent, and a positive hexadecimal denominator. They do not use a rounded floating-point acceptance verdict.

The stdin/stdout example accepts one digest argument:

```sh
cargo run --locked --offline --example weight_belief_l1_certificate -- \
  --expected-request-sha256 <lowercase-raw-request-sha256> < request.json
```

The example exits 0 after a valid supplied-LP certificate and 2 after rejection. Rejections produce no accepted certificate on stdout. Callers must also impose external CPU, memory, wall-time, and stream limits; the primitive's cooperative deadline does not bound a blocked stdin stream.

## Frozen qualification evidence

The initial qualification used Rust 1.95.0 and a separate minimal Cargo harness with ordinary dev/test `opt-level = 1`, `debug = 2`, overflow checks, one compilation job, and one CPU. All 26 selected dependency versions and checksums matched the original HeptaRuntime main lock. Dependencies were copied into an independently owned vendor snapshot and rebuilt; old debug-zero research rlibs were not used.

The copied core and sibling tests passed all-targets Clippy with `-D warnings`, build, and 17 nextest tests in separate processes with one test thread and zero retries. Twenty frozen wire cases then passed their original expectations: five exact valid cases and fifteen rejection cases. Controls include the original RHS versus its upward envelope, a subnormal lost by rounded subtraction, a violated zero-dual row, negative multipliers, non-finite words, separate norm budgets, malformed or oversized rationals, wrong digest, unknown fields, trailing JSON, the input cap, and bounded error output.

One previously frozen actual request was then executed. It contained 1,017 original constraints, 49 coordinates, nine nonzero retained multipliers, and nine changed parameter words. All original primal constraints were checked, with 50,274 counted scalar products. An independent Python `Fraction` implementation checked the retained raw Rust output against the original constraints and previous scaled-dual receipt. It verified the exact upper/lower/scale/gap values, including the strict bound:

`0 <= candidate L1 suboptimality < 2.374676629e-5`.

The candidate L1 upper value was exactly `29340686641047471 / 9007199254740992`. The strict gap applies to this supplied frozen continuous LP.

| Evidence | Identity |
| --- | --- |
| Frozen V2 source/request archive | SHA-256 `28099ee71f3562047a14ee23efcb8caf400931a9f11e72ac16ccf1aaf1d1691e` |
| Core copied without byte changes | SHA-256 `85096cbf281204b7706695d39dff98b09739053461d5ec9f5ef7726729713d1f` |
| Sibling tests copied without byte changes | SHA-256 `0d6c1f9bc3c2b5eb9c0c54327fa764903b2ba6a340ec66944e9beedf8019f69c` |
| Actual request, 1,866,515 bytes | SHA-256 `38aec27ab449ace432e94e20b126e74fe8d4da8ecb334ab504bccdeefcdde359` |
| Raw actual stdout, 4,107 bytes | SHA-256 `1c566bfecb469a99149df7361efd7cadc52ab8fb14bfeaea836d19fefdda2021` |
| Independent Fraction receipt | SHA-256 `bf7bf855f2a1619b1d4e8e1992294b4fec097f77a34ee4fab510a8165aa13b5d` |
| Complete raw qualification output archive | SHA-256 `d32eed881581f23e80abf1f27ce221df3ec25b7f72497a98abf0fd37390a537c` |

The observed actual verifier body took 13.177 ms, its supervised process took 23.010 ms, and the complete phase including input/tool pin checks took 207.402 ms. The process used 15.893 ms of CPU, with a recorded 22,966,272-byte maximum resident size; the whole supervision cgroup peaked at 73,199,616 bytes. The actual budget remained 15 seconds wall time, 10 seconds CPU, and 512 MiB, with no model forward, optimizer, training, or parameter-write operation. These are measurements of one exact certificate verification.

The first build attempt is retained as a supervision failure. Its log-size limit was incorrectly inherited as an 8 MiB generated-file limit, and the normal `serde_derive` linker received `SIGXFSZ`. No wire case or actual request ran in that attempt. A separately identified second attempt used a new empty target directory, a 256 MiB build-artifact limit, and an independently monitored 8 MiB log limit. Scientific 64 KiB stream/generated-file limits, mathematical source, inputs, profiles, tests, and expectations stayed unchanged.

The binary64 `units` function body is a reviewed 429-byte copy from the pre-existing exact-certificate module: body SHA-256 `640d4723f9ff59b7e29904df833e8d6b1294988fd7db1e7b9b4a2f32eec2847c`, original full-file SHA-256 `722b7c9402d79dfedabde3120307264376e9e04247cc52433f98101bf88e3e7f`. Its `UNIT_ORIGIN.json` is part of the frozen V2 qualification package. This provenance describes copied bytes; it does not claim a call through the original production implementation.

## Meaning of a successful certificate

The output explicitly keeps `source_authenticated`, `admission`, `quality_verified`, `uniqueness_claimed`, `minimum_L0_claimed`, `neural_NDU_optimality_claimed`, and `heldout_generalization_claimed` false. It reports zero writes, model forwards, optimizer calls, and negative-dual clipping.

A supplied-LP gap certificate does not establish minimum edit count, a unique candidate, global neural NDU optimality, trading benefit, or held-out model quality. The caller must establish source custody and any later edit-transaction or deployment permission independently.

The qualification described above covers the standalone mathematical core, tests, and driver. Importing the same source into HeptaRuntime requires the complete repository checks on the integration head, including both supported feature configurations and release gates. Those checks cannot be inherited from the minimal Cargo harness. The compatibility ledger is regenerated by its existing official generator, preserving its existing tool inventory and historical operation evidence.
