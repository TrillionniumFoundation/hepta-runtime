# QR numerical repair integrated with the all-cost owner

This edition combines the bounded ridge repair from PR #372 with the complete
all-cost artifact owner in PR #399. It preserves the existing supervised ridge
objective, tool parameters, trust-region path and all-cost quality rules. No
additional MCP tool is registered.

## Problem and change

A positive F64 ridge penalty can disappear when it is added to a much larger
Gram diagonal. Cholesky may fail, or may succeed on a rounded matrix that has
lost the declared penalty. Testing the residual against that same matrix does
not establish that the intended objective was solved.

The unconstrained path now detects this case and uses bounded, centered Givens
QR on the augmented square-root problem. It retains the original penalty and
proximal anchor without adding jitter or rescaling features. Additional work is
charged before allocation against the existing arithmetic ceiling and shared
deadline. The explicit joint L2 radius path retains its own solver and refusal
behavior; it cannot silently accept an unconstrained fallback.

The six production files are the server registration description, ridge module,
QR implementation and tests, numerical documentation, and the official current
compatibility ledger. The current ledger was regenerated from 444 mapped inputs;
its historical qualification claims were not reauthenticated. See
[`NUMERICAL_RIDGE_QR.md`](../../docs/weight-runtime/NUMERICAL_RIDGE_QR.md).

## Actual isolated validation

`VALIDATION_SUMMARY.json` binds the source, binary and private original receipts.
All validation below used the same new complete CLI, with source and binary
identity checked again after execution.

| Validation | Observed result |
| --- | --- |
| Format and both feature configurations of Clippy | Passed |
| Focused no-default-feature tests | 111 passed: the prior 88 plus 23 ridge tests |
| All-feature ridge tests | 23 passed |
| All-feature external MCP tests | 2 passed |
| Complete all-feature CLI | Built successfully in the declared low-optimization profile |
| Generic numerical controls through real stdio MCP | Two lost-penalty cases solved; an explicit-radius case refused |
| Frozen negative 64-world cohort | Rejected, fully restored, and replayed from the same durable completion |
| Frozen positive 64-world cohort | Accepted and fully restored by the native transaction |
| Pre-effect identity controls | Wrong reference, wrong baseline word and stale implementation identity refused |
| Full registry readback | 121 tools, unchanged names; complete schema response retained privately |

The numerical and negative session made 10 RPCs and passed 159 checks. The
positive session made 3 RPCs and passed 250 checks. Restoration was performed by
the native owner; neither harness issued a separate patch or restore RPC. No
live model, active pointer or running service was changed.

The first build qualification remains a recorded **FAIL**: nextest actually
passed 111 tests, but the harness incorrectly expected 110. The successor bound
the same source, tools and original logs, reused only the four commands already
completed successfully, and ran the remaining four commands. The eight commands
include one cache copy and seven verification or build stages. Both attempts and
their actual costs are retained. A warm dependency cache was used.

This local qualification used Rust 1.95.0, nextest 0.9.137 and a recorded dev/test
profile with optimization and LTO disabled. It does not claim that a normal
release build or the entire repository test suite ran locally. The new PR's CI
must establish its own result; successful CI for its parent is separate evidence.

## What is established

The generic examples use no checkpoint. Their exact real minimizers are computed
from the supplied binary64 values with rational arithmetic. The largest observed
F64 error was less than `3e-16`. The controls demonstrate numerical preservation
of the declared ridge objective, not increased model accuracy or financial value.

The cohort qualification is limited to the existing fixed-reference, finite-graph
contract: unit discount, nonnegative individually rounded Q32 fees, realized
clipped terminal rewards, and extra cumulative cost that does not alter features,
legal actions or the probability law. Noninferiority for every nonnegative extra
cost is separate from strict mean improvement at zero extra cost. These checks
do not establish unseen-world performance or a global weight-space optimum.

The candidate planning and terminal compiler used for these frozen cohorts remain
external. The native runtime owns parameter artifacts, validates its declared
quality contract, preserves durable failure evidence, and applies the complete
inverse. This PR does not make GPT an autonomous circuit-search optimizer, and
does not integrate the separate fixed-scalar Reset experiment.

## Public projection and private evidence

This directory contains an anonymous compact summary and generic numerical
controls. It intentionally contains no raw checkpoint, world graph, host path,
account identifier, credential, raw journal or private storage link. The complete
208-file original evidence archive is retained separately for authorized audit;
its SHA256 and receipt bindings are in the summary. The compact public projection
is not a substitute for reproducing those private cohort qualifications.

Run `python qualification/qr-all-cost-integration-20261205/verify_public.py` from
the repository root to check the six source hashes and exact arithmetic of the
public numerical examples. This small projection verifier does not invoke Rust,
perform model inference, or reauthenticate the private original evidence.
