# Exact functional-span preflight for the shared cosine head

This is an isolated, standard-library-only Rust qualification crate. It reads
finite F32 matrices, maps their exact dyadic values into a prime field, and emits
deterministic nonzero-minor certificates. Its conditional gate can reject one
specific proposed edit family before searching weights. It performs no model
forward, derivative, optimizer update, checkpoint write, or production action.

The native kernel was compiled and executed on authenticated original inputs
in GitHub Actions run [46348306073](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/46348306073),
source `c3eb3ea56073a325720e47e89b3c084a213a6b94`. All three actual-source rank
comparisons, four arithmetic controls, check, clippy, and release build passed.
The first CI run failed only the formatting gate; the accompanying formatting
change is being qualified separately. Total native CPU for the three real
matrices was 0.021660 seconds, with no model forwards or parameter edits.
No Rust toolchain was installed on the shared local host.

## Actual source and orientation

The authenticated source is historical seed 137, not the current live training
process. The logical matrix is `W[96,256]`, stored transposed in `out.1.weight`.
Both feature branches have width 96 and use row vectors:

\[
s_{ic}(W)=12\frac{f_i W(g_cW)^T}{\|f_iW\|\|g_cW\|},\qquad M=WW^T.
\]

Thus the metric has 4,656 symmetric coordinates. The code must not silently use
`W^T W` or freeze the text consumer. Existing Runtime PRs #189 and #204 contain
the exact scoring kernel and authenticated role map respectively.

The source archive and extracted files were independently hash checked:

| Item | SHA256 |
|---|---|
| Original tar | `012de46ecaf47d330e32b44ad8792b8189777cf58d2cd93c3156d0f9396ddb35` |
| `parent.pt` | `cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4` |
| `basis.npz` | `af7f96eaf1e3de6cb997678fea34be8d05e77ac2d0f4fc6074d9daeb6c93cfd2` |
| Logical F32 head | `ce4f5c1d22af0c249530d38bba2fd6505e0a7f6b45bd415d7a7da8f7df350dc6` |

Only `W0`, `train`, `train_y`, and `text` are decoded. The archive's held members
were never extracted, and basis DEV arrays were never decoded. Of the 4,984
train rows, 2,184 with labels at least 36 form retention, and 2,800 form target.
The text array has 72 rows. Raw model/feature data are excluded from this crate.

## Finite-edit theorem and its exact scope

Let the proposed edit change `M` to `M+H`. Assume the same shared linear factor
graph and the same class texts; all involved query norms and class-text norms
are fixed by the edit and remain nonzero. Define

\[
U_R=\operatorname{diag}(\|f_rW\|^{-1})F_R,
\quad d_c=\frac{g_c}{\|g_cW\|}-\frac{g_0}{\|g_0W\|}.
\]

The change of each class margin relative to class 0 is exactly, for a finite
edit, `12 U_R H d_c^T`. This is a bilinear identity, not a Taylor approximation.
Equality of retained softmax distributions is equivalent to equality of their
class margins. Consequently, if `F_R` has full column rank, exact retention
implies `H d_c^T=0` for every class. The same identity then gives zero margin
change on **every** target query whose norm is fixed. Target CE and argmax are
unchanged. A positive weight-distance penalty cannot turn such an edit into an
improvement of `CE + exact-retention + distance`.

The gate therefore returns `BLOCKED_FOR_DECLARED_NORM_LOCKED_FAMILY` only when
the retained feature matrix is certified full column rank and all five family
conditions are explicitly declared. Otherwise it returns `UNRESOLVED`.

The gate does not verify a candidate's norm constraints. Its result is a theorem
about an owner-declared search family, not evidence that arbitrary candidate
weights meet the hypotheses. In particular, it does **not** rule out edits with
nonzero retention KL, changing normalization, different upstream features,
different class features, or a changed graph. The actual existing compiler's
soft KL/radius objective remains outside this refusal theorem.

## Why the rank claim is exact

Every finite F32 input is an integer times a power of two. The map to
`F_p`, with `p=1,000,000,007`, is exact because two is invertible modulo this
prime. Gaussian elimination chooses the first nonzero pivot row in increasing
column order. Its result includes the original row indices, pivot columns, and
the determinant of the corresponding ordered minor modulo `p`.

A nonzero modular minor proves that the same minor is nonzero over the exact
F32 dyadic rationals. Full column rank is therefore certified without an SVD
tolerance. A rank smaller than the column count only gives a rational-rank
**lower bound**: a nonzero rational minor may vanish modulo this prime. Such a
result does not authorize an impossibility claim. The returned nullspace basis
is explicitly a finite-field basis; it is not presented as a real nullspace.

All input words are checked for NaN/infinity before elimination, even if an
early full-rank pivot would otherwise be possible. Subnormals and signed zero
have their exact IEEE-754 dyadic interpretation. Shape and scalar-work limits
are validated before allocating the elimination matrix.

The frozen Python reference gives:

| Matrix fed to Rust | Shape | Certified rank | Ordered minor modulo `p` |
|---|---:|---:|---:|
| Retention features | 2,184 × 96 | 96 | 46,074,506 |
| Transposed logical parent | 256 × 96 | 96 | 709,855,870 |
| Transposed text features | 96 × 72 | 72 | 643,989,101 |

`REFERENCE.json` retains every pivot row and column and both raw-matrix and
framed-input SHA256 values. It includes no feature or checkpoint payload.

## Native API and standalone qualification

The pure library API is `rank_f32_le(rows, columns, bytes)`. The conditional gate
is `assess_family(certificate, family)`. Neither reads ambient files. The CLI
accepts an `HCRANK01` frame: 8-byte magic, two little-endian u32 dimensions, and
exactly `rows*columns` little-endian F32 values. Extra/truncated data are refused.
The standalone CLI does not claim it authenticates a checkpoint. Source binding
belongs to the calling owner or the qualification driver.

On a host with the existing required toolchain:

```sh
cargo +1.95.0 fmt --all -- --check
cargo +1.95.0 check --locked --all-targets
cargo +1.95.0 clippy --locked --all-targets -- -D warnings
cargo +1.95.0 test --locked
cargo +1.95.0 build --locked --release --bin shared-cosine-rank
python qualify_actual.py \
  --basis /owned/original/basis.npz \
  --parent /owned/original/parent.pt \
  --binary target/release/shared-cosine-rank \
  --out /new/evidence/rank-source137
```

The driver authenticates the complete original files, verifies original storage
and logical transpose, rebuilds the exact three framed inputs, and compares all
native indices/ranks/determinants with the frozen Python oracle. It checks input
and executable hashes after execution, records CPU/wall cost and create-only
claims, charges exceptions as unknown, and does not retry. Temporary raw matrix
files are removed when the driver exits. Only metadata are retained in evidence.

Four sibling-file unit controls cover exact dyadic endpoints and pivot order,
the finite-field nullspace/scope distinction, nonfinite rejection, and
shape/work refusal. These support the actual three-matrix qualification; they
are not model-quality experiments.

## Relation to the completed Python diagnostic

The broader diagnostic in the parent directory additionally used NumPy to
measure the task functional geometry. Under text-margin locks the remaining
symmetric metric family has dimension 325. The 2,184 retention norm rows span
all 325 numerically (`s_min=7.8518e-8`, condition number `4.1834e6`). This is
reported as numerical evidence, not an exact algebraic certificate. The
stronger zero-score-change family has dimension 300; a rational text-nullspace
construction and another modular rank certificate show its norm locks have
rank 300. Those additional operations are not ported to this minimal crate.

For fixed norms, the observed RMS target-margin movement is bounded above by
`3.5161761783` times retention-margin movement. This is an unweighted margin
bound, not a direct KL or downstream NDU guarantee.

A fixed `eta=0.1` finite metric negative control was also run, without selection.
It changes only query normalization in the whitened text-nullspace. Algebra
predicts positive scaling of every logit in a row and exactly the same argmax.
On all 4,984 historical train rows, both the F64 factor and a stored-F32 version
changed zero argmax decisions. The predicted scaling matched actual F64 forward
scores to `4.80e-14`; CE and KL changed. Its relative weight radius was 1.9652%.
This demonstrates why a calibration effect must be separated from decision
repair. It is not a new good candidate; in this fixed direction CE increased.

## Integration with the existing program map

The authenticated `source::load(checkpoint, basis)` path from Runtime #204 should
remain the owner of source identities and original storage semantics. A future
read-only diagnostic adapter can select the retained rows, pass their F32 bytes
to this kernel, and attach the certificate to the immutable program map along
with the graph, feature, normalization, and implementation identities.

The planner should request a named edit family. If it proposes exact retained
distributions with fixed query/text norms and nonzero target margin gains, the
rank theorem permits an early, explanatory refusal. If it allows soft retention
or changed norms, this component returns unresolved and passes the task back to
the existing scoped planner/evaluator. It neither widens mutation authority nor
changes the native compiler, writer, transaction owner, or rollback path.

No production integration, complete encoder semantics, live training checkpoint
access, or fresh endpoint-quality qualification is claimed by this crate.
