# Native shared-head objective compiler — unqualified source draft

This isolated Rust crate implements the proposal-generation stage that was still
missing after the real-checkpoint scoring, source admission, and rollback work in
PRs [189](https://github.com/TrillionniumFoundation/hepta-runtime/pull/189) and
[190](https://github.com/TrillionniumFoundation/hepta-runtime/pull/190).

**The first bounded CI run compiled this crate, passed all eight analytic/kernel
unit tests, and built a release executable.** Run 46265801244 failed only its
format check; its exact formatter output and resolved lock are now committed.
The corrected source at 11ddec5ebcf926447bbab66576ae30222a8eeace then passed
check, all eight tests, release build and formatting in run 46266108134.
See CI_GREEN_BUILD.json for its exact identities. The later c985a4021bf8b6fb3927f39fa9ac52b1eee5a295
revision passed nine tests, including a complete public synthetic compiler call,
and all check/release/format gates in run 46266680802. Its four compiler tests
completed in 0.64 seconds as one group, including the synthetic case; this is not
a real-data compiler timing. CI_SYNTHETIC_BUILD.json preserves the original build
record and corrects its older imprecise wording about whether any compiler ran. The
initial source publication preceded all of these checks after the local executor
became unavailable. This compiler has not yet run on any of the three real sources. Real-source compiler parity,
native new-candidate held transactions, and production integration remain pending.
Previously qualified binaries and receipts retain their original hashes; adding
these source files does not requalify those binaries or their new dependencies.

## Fixed function and method

The only admitted source profiles are the three original CREMA-D checkpoints
with seeds 137, 311, and 557. Complete original checkpoint and basis archive
SHA-256 hashes are checked before interpreting tensor storage or ZIP metadata.
The actual original head is transposed from its authenticated PyTorch storage
without executing pickle. It must equal the cached F32 head byte for byte.

The model function is the shared 96 by 256 factor in both branches:

    Z(W) = 12 normalize(X W) normalize(T W)^T

The training cache has 4,984 examples, the dev cache 1,147 examples, and there are
72 text keys. Labels below 36 define the target partition. Both feature and text
normalizers depend on the same W. Zero or near-zero metric norms abstain; this
FP64 smooth quotient is not a qualification of a clamped live FP32/HIP graph.

The method ports the objective-matched V4 implementation from
[private-ci 7381](https://github.com/TrillionniumFoundation/hepta-private-ci/pull/7381),
source commit 4a4e968fdd3e0599e82b8bda377ca0c672bea016:

1. Evaluate one analytic target cross-entropy gradient at the parent.
   The retained parent-distribution KL and weight-delta penalty have zero gradient
   there. This derivative includes both tied consumers.
2. Compute the thin SVD of that 96 by 256 gradient and retain the first sixteen
   rank-one Ui Vi^T directions. The maintained nalgebra implementation performs
   the SVD; no custom unqualified SVD is substituted.
3. Evaluate sixteen exact two-sided directional score derivatives and remove each
   row's class mean. Check their loss-gradient contraction against the full
   gradient, retaining the original one-percent consistency refusal threshold.
4. Form the Fisher matrices separately averaged on target and retained examples,
   then H = F_target + F_retained + 0.002 I. The local objective is the same
   target CE + retained KL + 0.001 squared weight delta used by the BP comparator.
   There is no additional 0.01 KL cap.
5. Minimize g^T alpha + alpha^T H alpha / 2 on the ball of radius 0.2 ||W0||.
   A bounded library symmetric eigensolve and scalar multiplier bisection provide
   the solution. Positive definiteness, stationarity, complementarity, and
   feasibility are checked.
6. Evaluate exactly KEEP, quarter, half, and full delta on dev. Each non-KEEP
   choice is rounded to F32 and admitted with exact integer arithmetic:
   25 sum(delta_word_integer^2) <= sum(parent_word_integer^2), using units 2^-149.
   At most eight deterministic inward corrections by 1 - 2^-20 are allowed.
7. Preserve the original dev retention gates: retained NLL increase at most 0.10
   and retained top-1 decrease at most 0.02. Among retained choices select minimum
   target NLL, represented update norm, then original choice index. The target
   NLL improvement threshold of 0.10 is separately reported as a quality gate.

This is derivative-assisted local objective compilation. It is not gradient-free,
not a proof of an optimal network edit, not an end-to-end financial-value result,
and not a general NDU optimizer. The only exact optimality statement concerns
the declared positive-definite sixteen-dimensional quadratic on its ball.

## Boundaries and accounting

The pure numerical compiler accepts an already authenticated source structure.
Its CLI admits only the three fixed original profiles. It exposes no MCP route,
generic edit authority, network access, training process control, or model
adoption operation. The existing generic 1,024-word edit limit remains unchanged.

Per successful parent, the intended native costs are one train score context,
one analytic gradient, sixteen exact JVPs, one SVD, one symmetric eigensolve, and
four dev score contexts. The parent dev result doubles as KEEP. The original
Python study performed five dev score calls; its historical cost must not be
rewritten to match this cache reuse. There are no held evaluations, encoder
forwards, optimizer updates, or production promotions in the compiler.

A create-only owned directory and durable intent precede all model work. Its
upper-bound claim remains charged after error or termination; an incomplete run
has an unknown exact consumed prefix. The compiler has a cooperative 60-second
compute deadline, while its differential context has a 30-second deadline.
Bounded library decomposition calls can return only after their iteration cap or
completion, so these checks are not hard wall-clock preemption. The qualification
driver additionally imposes a 75-second process timeout.

This is a per-invocation research claim, not the production session quota ledger.
A fresh directory must not be used to disguise an interrupted invocation as free
work. No automatic retry or automatic reuse of a failed directory is implemented.

Publication writes candidate artifacts before RESULT.json. Only a complete,
parseable result with all artifact hashes verified is a successful proposal.
Partial files or directory existence do not prove completion. This is owned
0700 research scope, not a defense against a hostile same-UID path adversary,
and it is not a crash-atomic production model publisher.

## Build and source review

The crate is outside the runtime workspace. It adds no root Cargo dependency and
does not change persistent runtime journal identity through the root manifest.
It uses exact direct versions of nalgebra 0.34.1, flate2 1.1.10 and serde_json
1.0.151. The original Cargo.lock generated on the unavailable executor was unrecoverable.
The first bounded CI run resolved and recorded its own lock before using --locked
for every build and test. That exact 13,466-byte lock is now committed with SHA-256
3dc33dbe4831dbf729cae394baa46ee900afc3927023ff9c19fba3e8688cbc98.
New builds use that committed resolution. The earlier pre-outage resolution is
not assumed to match it.

The CI job has read-only repository permission, no credentials, no data upload,
a ten-minute ceiling, exact source checkout, and Rust 1.95.0. It checks the
isolated Rust targets and analytic unit cases only. It does not fetch any private
checkpoint, run a training job, or declare real-source parity. Its formatting
report is separate from compilation and tests so an unformatted source draft
cannot hide a compiler error behind an earlier formatting failure.

New sibling unit tests cover an independent analytic ball solution, an interior
solution/non-SPD refusal, a known full-size diagonal SVD, and two-sided finite
differences with a one-gradient/sixteen-JVP budget. A further public synthetic
full-shape case exercises the complete compiler, requires an actual selected
edit, and compares its stored-F32 dev output with an independent factor-space
forward. It contains no original model or cache. These numerical unit/integration
tests do not substitute for the original checkpoint experiment. The exact local
optimality argument and its limits are in MATHEMATICAL_CONTRACT.md.

## Intended real-source invocation

After committing the resolved lock, formatting, compiling, and recording the
new exact executable hash:

    cargo +1.95.0 build --locked --release --manifest-path qualification/shared_cosine_compiler_20261129/Cargo.toml
    target/path/hepta-shared-cosine-compiler parent.pt basis.npz NEW_PROPOSAL_DIRECTORY

The output includes the native selected F32 bytes, all four candidate byte
arrays, gradient, directions, raw delta, selected dev scores, source identities,
solver residuals, actual operation counts, and candidate SHA. Every native
candidate owns its newly computed identity; Python's candidate SHA is never
substituted for a different native byte sequence.

The unexecuted qualification driver freezes tolerances, binary/source identities,
and operation budgets before dispatching at most three native compilations:

    python3 qualification/shared_cosine_compiler_20261129/qualify_compiler.py \
      --binary /exact/native/compiler \
      --archives /original/basis-parent-tars \
      --python-evidence /sealed/results_v4 \
      --output /new/qualification-directory

It extracts parent.pt and basis.npz only. It seals all three native candidate
hashes before comparing them with the frozen Python V4 choices. The independent
factor-space reference checks gradients, the SVD direction projector, raw delta,
stored-F32 admission, dev function values, selection gates, and selected indices.
SVD sign differences are immaterial. The comparison costs up to three additional
reference gradients, three SVDs, and fifteen cached dev head evaluations, all
reported separately from native compiler work. A failed tolerance is a failed
qualification; tolerances must not be relaxed after looking at the result.

The driver deliberately does not load held.npz. After all new candidates are
sealed, the already qualified source-adapter and transaction can independently
evaluate their actual F32 bytes under the unchanged held gate and always restore
the parent. Each new compilation seal needs its own bounded source-admission and transaction
receipt. An older mathematically identical candidate can provide historical
comparison evidence, but it does not authenticate this compiler's new selection
capsule or authorize copying an old transaction completion claim.

## Remaining integration work

This proposal compiler source addresses an algorithm implementation gap. It does
not by itself close the separate implementation and deployment tasks listed in
the source adapter's MCP_INTEGRATION_GAPS.md: owner-bound native routing, artifact
resolution, source-certified full-checkpoint publication, effect ownership and
cancellation, live graph/FP32 parity, task-value objectives, fresh future adoption
evidence, and shipped-binary device qualification.

The previously verified Python V4 candidate transactions passed the internal
quality gate on seeds 137 and 557 and failed retention on 311. That evidence
belongs to those exact old candidate bytes. The outcome for this new native
compiler remains UNKNOWN until it actually runs and passes the declared chain.
