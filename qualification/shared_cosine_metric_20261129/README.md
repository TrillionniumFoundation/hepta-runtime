# Shared cosine head: native differential and owned research transaction

This standalone Rust package evaluates the **actual tied 96 × 256 CREMA-D head**
from the three retained Hepta Neuron parents. It closes a specific verification
gap: modifying the shared matrix changes both the audio/video and text branches,
and every candidate must be scored with that complete function before a quality
decision. It also provides a bounded, source-independent inverse for an owned
research copy of that matrix.

This package is not registered as a production MCP tool. It does not increase the
generic weight editor's 1,024-word authority, change a live checkpoint, or execute
the upstream encoder. The research profile is explicitly fixed to one complete
24,576-word F32 matrix and original cached preprojection features. Every completed
transaction restores its parent, including candidates that pass the research
quality gate. The executable cannot promote a model.

## Function and differential

For audio/video features H, text features T, and the **same** matrix W on both
branches, the original score is

```text
z[i,j] = 12 * dot(H[i] W, T[j] W) / (norm(H[i] W) * norm(T[j] W)).
```

Writing M = W Wᵀ gives the equivalent quotient

```text
z[i,j] = 12 * (H M Tᵀ)[i,j]
             / sqrt((H M Hᵀ)[i,i] * (T M Tᵀ)[j,j]).
```

The kernel computes the score, cross-entropy gradient, score JVP/VJP, and a
matrix-free GGN product Jᵀ H_CE J. A metric-space covector G maps to the tied
weight gradient as 2 sym(G) W. It includes both normalization derivatives and
both uses of W. No automatic-differentiation framework is used; these operations
**do calculate gradients**. They are not a gradient-free learning method.

The transaction calls `scores_only`, which calculates no gradient, JVP, VJP, GGN,
or optimizer step. Both modes use FP64 arithmetic on the supplied stored values.
The identity is restricted to norms strictly greater than 1e-12. Near-zero states
cause abstention; this package does not substitute a different clamp function.
Shapes, finite values, scalar work, and a 30-second kernel deadline are bounded.

## Observed qualification

The compact machine-readable evidence is in `evidence/VALIDATION.json`.
`evidence/TRANSACTION_PROTOCOL.json` preserves the protocol, input commitments,
source commitments, and original binary SHA. Raw checkpoint/data payloads are not
included in this repository.

### Three real parents

The first qualification used all 4,984 cached training rows, 72 text prototypes,
and the retained W for seeds 137, 311, and 557. It compared Rust against an
independent NumPy implementation of the original two-branch factor graph, then
checked a central finite difference in W space. It loaded no held arrays.

| Quantity | Maximum absolute difference over three parents |
| --- | ---: |
| Scores | 2.48690e-14 |
| Weight CE gradient | 1.31839e-16 |
| Score JVP | 1.06581e-14 |
| Weight GGN product | 7.80626e-17 |
| Finite-difference loss directional derivative | 1.10069e-11 |

Freezing the text branch produces a different objective. Against the actual tied
gradient, that negative control had relative L2 errors of **104.0%, 100.6%, and
69.9%**. Numerical parity does not establish that an edit improves model quality.

Observed native complete derivative computation took 0.156–0.212 seconds; the
NumPy factor reference took 0.119–0.182 seconds in the same qualification. These
measurements do not establish a native speed advantage and exclude encoder work.

### Already sealed candidate replay

A separate replay evaluated parent, secant, frozen-target, and subspace-BP heads
on all 1,311 cached held rows for the same three parents. All 12 numerical
comparisons passed. Each candidate family remained 0/3 on the original quality
gate. Those held examples had already been used by the scientific study; this
replay supplies implementation parity, not another independent statistical trial.

The first controller invocation exhausted its filesystem after eight completed
native calls, while writing the ninth input. The continuation verified exact
reconstructed input bytes and reused the eight original outputs; it executed only
the remaining four calls. The eight unpersisted process-wall timings are UNKNOWN.
No model work was refunded or silently rerun.

### Real parameter transactions and crash recovery

The fixed transaction uses the original gate on the original held partition:

- new-class NLL must improve by at least 0.10;
- protected-class NLL may rise by at most 0.10;
- protected top-1 accuracy may fall by at most 0.02.

New classes have labels below 36; protected classes have labels at least 36.
Gate comparisons have the declared 1e-12 numerical tolerance. The update-radius
admission is a separate check, accumulated in F64 over the final F32 values.

| Sealed candidate | Seed | Research gate | Final owned weights |
| --- | ---: | --- | --- |
| Fair-scaled full-function BP | 137 | Pass | Exact parent restored |
| Fair-scaled full-function BP | 311 | Pass | Exact parent restored |
| Fair-scaled full-function BP | 557 | Fail | Exact parent restored |
| Equivalent-function canonical secant factor | 137 | Fail | Exact parent restored |

The four complete transactions made **12 complete cached-head forwards**, with
zero gradients and zero optimizer steps. All four recovered the original F32
bytes and reproduced the original output bits. Four cold recoveries after source
bundle deletion succeeded without any model forward. Repeated recovery made no
persistent change.

Three other sealed `full_radius` candidates exceeded the requested radius after
F32 storage. Their measured relative norms were 0.2000000000402269,
0.2000000001143838, and 0.20000000024029985. All three were refused before journal
creation, parameter publication, or forward execution. The qualification did not
relax the radius or change their bytes. Subsequent candidate compilers must check
the represented values before sealing; mathematically clipping an unrounded
matrix to the boundary is insufficient.

The actual owned crash experiment stopped a child after candidate publication and
its first persisted phase claim, verified the stopped state, and killed it with
SIGKILL. A simultaneous recovery was refused while the original process held the
OS lock. After source deletion, a fresh process restored the exact parent using
the retained candidate and XOR inverse. The interrupted forward count is UNKNOWN
within its one charged phase; it was not reported as zero or used for a quality
decision. Recovery executed zero new forwards. This is an observed process crash,
not a simulated return-code branch.

The canonical factor is a replay of the existing Procrustes/canonical-factor
method. Its equivalent function inherits the original candidate's failed quality
gate. No capability improvement is attributed to choosing a cheaper factor.

## Transaction contract

`run` admits a fully hashed bundle and creates a new private directory. It binds
parent and candidate parameter bytes, XOR inverse, input features and labels,
selection commitment, source-model commitment, graph, task, gain, executable,
embedded kernel source, boot identity, and the original BOOTTIME deadline.

Publication uses create-only hard links after file fsync, then directory fsync.
The effect owner holds `flock`; a second process cannot restore its working copy
while the original process is running. Each model phase persists an immutable
claim before computation. Admission is checked again after that claim is synced,
immediately before forwarding. A spent claim cannot authorize a retry. The
60-second allowance never resets on recovery.

Normal completion requires restoration of the exact parent bytes and identical
restored score bytes and loss bits. Quality failure or an incomplete numerical
result cannot become an accepted outcome. The inverse remains permitted when the
forward deadline expires. The independent `recover` command reads no source
bundle and performs no model computation; it accepts only a working copy whose
hash is the original parent or original candidate.

Cold recovery distinguishes **exact parameter inverse** from
`function_capsule_verified`. The latter additionally requires retained original
inputs and the same executable/kernel commitments. Changing the retained input
can still permit a verified weight inverse, but cannot claim the original
function was restored. A changed inverse is refused without changing retained
files. Neither receipt authorizes adoption.

The directory is owned by this research process and is assumed not to be modified
concurrently by a hostile process with the same UID. The path-check/open sequence
is not a same-UID adversary boundary. Native code verifies the commitments it is
given; the Python runner checks the frozen source archives, NPZ payloads, and
selection seal. A caller-supplied hash string alone does not authenticate the
external selection procedure. These limits are recorded in
`STATIC_REVIEW_WSP_LITERATURE.json`.

## Build and reproduce

The package is isolated from the root workspace by its own `[workspace]` and uses
the runtime's `sha2 = "0.11"` dependency family. Rust 1.95.0 on Linux x86_64 was
used for the recorded release build and four structural library tests. The crash
runner uses Linux signals and the transaction uses Linux BOOTTIME and `flock`.

```bash
cargo test --locked --release --lib
cargo build --locked --release --bins

python qualify_actual.py \
  --binary target/release/shared-cosine-metric \
  --archive137 /path/to/basis-parent-137.tar \
  --archive311 /path/to/basis-parent-311.tar \
  --archive557 /path/to/basis-parent-557.tar \
  --out /path/to/new-kernel-evidence

python qualify_transaction.py \
  --binary target/release/shared-cosine-transaction \
  --archive137 /path/to/basis-parent-137.tar \
  --archive311 /path/to/basis-parent-311.tar \
  --archive557 /path/to/basis-parent-557.tar \
  --study /path/to/sealed-results-v2 \
  --gauge /path/to/sealed-gauge-replay \
  --out /path/to/new-transaction-evidence
```

Python requires NumPy. The runner checks the exact historical archives and
selection schema; it is not a benchmark for arbitrary heads. Source `.pt` files
are hashed as bytes and never unpickled. Each new experiment must use a new output
directory and declare its forward budget before dispatch. The optional
`qualify_selected.py --resume` path is scoped to the documented eight-completion
filesystem interruption, not a generic permission to repeat failed experiments.

Direct transaction CLI:

```text
shared-cosine-transaction run BUNDLE EXPECTED_SHA NEW_JOURNAL
shared-cosine-transaction stage BUNDLE EXPECTED_SHA NEW_JOURNAL
shared-cosine-transaction recover JOURNAL
```

`stage` creates the owned candidate/inverse capsule without scoring or promotion;
`recover` restores it. Bundles are explicitly constructed by the qualification
runner and must match the fixed profile. Raw parameter and dataset files are
deliberately not embedded in source control.

## Remaining boundary

This work qualifies tied-head math and an owned research transaction. It does not
close native full-encoder execution, production MCP integration, independent
future-episode adoption evidence, cross-device FP32/HIP parity, or HeptaTrader's
First-Passage/Reset, belief, continuation-Q, and NDU value-control gaps. It also
does not demonstrate that direct editing beats the fair BP baseline. Those are
separate claims requiring their own data and execution evidence.
