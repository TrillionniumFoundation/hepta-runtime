# Frozen posthoc pointwise gates for the retained nine-case replay

Status: source/protocol preparation only. No archive, NPZ header, logits,
checkpoint, model, optimizer or scientific runner has been executed during
preparation. This diagnostic does not dispatch or modify the independent root-owned full90 experiment.

## Question and fixed scope

The completed paper-method replay selected candidates on validation balanced
accuracy improvement with at most 0.02 per-class recall loss. It did not impose
Hepta's no-increase condition on every previously correct row's CE/Brier.
This diagnostic asks how those different gates classify the already selected
artifacts. It cannot select a new artifact, strength, direction or checkpoint.

All seven arms and all nine cases are retained. Source fallbacks and identical
artifacts remain in their original arms; unique logits are decoded and given
descriptive metrics once per case/digest. The source and selected artifacts
produced 47 unique arrays altogether. No new image, forward, optimizer,
parameter decode or parameter edit is permitted.

Public provenance is frozen in POSTHOC_PLAN.json from runtime commit
4e4df3571b3add7c3d49312d0f94df868e6c3a2f. replay.py binds labels to uint8[10000],
logits to float32[10000,10], and sample order to the original official-test
range(10000). The existing TEST_RESULTS records bind selected digests and
confusion matrices. The protocol does not claim an NPZ header has already
been decoded merely because source code predicts its layout.

## Exact target semantics

The mathematical losses in this diagnostic are ideal-real softmax CE and
sum-over-class Brier applied to the exact finite values represented by the
recorded F32 words. They are not the finally rounded Torch loss values.
They are also not the unrounded affine map h*W, a newly evaluated model, or
an ideal parameter-damping ray.

For each case separately, let R be the rows whose original retained source
has first-index argmax equal to the fixed one-hot class y. Argmax and ties
are reconstructed using integer keys for finite binary32 words. Positive
words are ordered after negative words, negative words reverse bit order,
and both signed zeros map to one real value. This avoids floating subtraction
or approximate logits when deciding signs, maxima or equalities.

Before invoking the single-column theorem for a row, every non-target F32
word must be identical between the source and candidate. This is checked
even for methods whose original parameter support was restricted to one
readout row. Any observed non-target word drift is reported separately.
The prior replay's frozen-parameter and hidden-feature checks are provenance;
this diagnostic does not reopen their checkpoints to repeat those checks
or diagnose a new rounding mechanism.

If every logit is exactly the same real value, losses are exactly equal,
including the independently recognized signed-zero case. This equality is
not mislabeled as passing the stronger bit-identical single-column premise.

## CE: exact signs, no loss tolerance

For a single changed column c with displacement d, finite logits imply

  d CE_y(z+d e_c)/d d = p_c(d) - 1[y=c].

Hence the CE change is strictly positive for y!=c,d>0, strictly negative for
y!=c,d<0, and reversed for y=c. Equality is exactly d=0. The code determines
the sign of d by exact binary32 ordering; it does not subtract two F32 or F64
numbers and does not call exp/log to make this strict decision.

This theorem applies to all rows, whether the source was correct or wrong.

The original symbolic note is runtime blob
76d002ac47b44c1c8c55eb7ede4204c3119320f5,
SHA256 be8918352992206cb3eedd1cfb25dd1c9e4bc83e661e2893f6420f7c2491bdb3.
No novelty is claimed for this softmax monotonicity result.

## Brier: full sign equivalence on the original-correct set

The stronger Brier statement was independently rederived from the source
softmax identity, agreeing with the root's published symbolic addendum:
examples/wsp_single_row_loss_gate/EXACT_BRIER_ORDER_ADDENDUM.md at runtime
commit 98763302da61e5a406ddb546dfc87ca7eb611b5b, blob
fc157d60c306c9a29528e54c121abbd029cc31a4, SHA256
e08d58800503f694edf3c4b1275a18df969dec7d726dc7e166594eb3a507781f. It requires
only that y is a maximum among the unchanged non-c logits when y!=c.
Every original-correct R row necessarily has this property, including a
first-index winning tie. Some originally wrong rows also have the property.

For y!=c, write q_j for the fixed conditional distribution among columns
j!=c, a=q_y and Q=sum_{j!=c} q_j^2. If y is maximal among these columns,
Q<=a because sum q_j=1. Let u=p_c(d), so 0<u<1 and du/dd=u(1-u)>0.
Then

  B(u) = u^2 + (1-u)^2 Q - 2(1-u)a + 1,
  dB/du = 2[(1+Q)u+a-Q] > 0.

Thus raising this wrong row strictly increases Brier along the entire real
d-axis, even after c becomes the overall maximum. Lowering it strictly
decreases Brier. An equivalent unconditional-probability check writes
s=p_c, q=p_y and S2=sum p_j^2. The unchanged-column order gives
S2<=s^2+q(1-s), hence

  dB/dz_c = 2s(s+q-S2) >= 2s^2(1-s+q) > 0.

For y=c, with fixed conditional non-c distribution q,

  B(u)=(1-u)^2(1+sum q_j^2),

so raising the true column strictly decreases Brier for every finite d,
without requiring a correct source. Equality is exactly d=0.

Therefore the strict CE and Brier sign classifications coincide on R when
the single-column bit premise holds. The implementation also applies this
same Brier proof to originally wrong rows whose true class is maximal among
non-c columns. For other nonidentical rows, Brier remains UNRESOLVED unless
a different independently justified certificate is introduced in a future
protocol. This frozen run introduces none.

This is a statement about one changed logit with fixed other logits and a
one-hot target. It is not a theorem for simultaneous multi-column changes,
mean/occupancy-weighted Brier, hidden-layer changes or nonlinear NDU.

## Exact and approximate outputs remain separate

For R, each loss gate is FAIL when any certified worsening is present,
UNRESOLVED when no worsening is certified but some rows remain unresolved,
and PASS only when every row is certified equal or improved. Exact first-max
label retention is a separate gate. There is no epsilon, allowance for a
small positive loss change, or automatic fallback to an approximate test.

All 10000 samples and R are summarized separately. Source/candidate ties,
non-target bit and real-value differences, target movement directions,
strict loss directions and unresolved counts are retained.

Stable float64 exp/log/fsum additionally gives descriptive CE/Brier values
for the 47 already retained logit arrays, plus samplewise floating difference
sign summaries. These estimates have no rigorous rounding-error enclosure.
They are always labeled UNENCLOSED_FLOAT64_ESTIMATE_NOT_STRICT_GATE and never
authorize PASS. Underflow or cancellation can make a descriptive floating
difference disagree with a mathematically certified strict sign.

The originally reported validation selections and floating test-gate flags
are copied unchanged. A separately named rational reconstruction checks
gain>0 and every class loss<=1/50 from exact confusion counts. A difference
from the historical floating threshold evaluation is preserved, not repaired
or silently substituted.

## Inputs, cost and audit trail

Only the three original case ZIP archives are opened as files. Their exact
opaque archive hashes are checked; only nine whitelisted TEST_LOGITS.npz
members are opened and decoded. Checkpoint members are never opened,
decompressed or deserialized. No image, feature, train split or validation
array is accessed. There is no download or package installation.

The completed-run caps are:

- Three opaque archive hashes: 22,240,828 bytes.
- Nine NPZ payloads: 17,496,290 compressed bytes.
- 56 bounded NPY headers: nine labels plus 47 unique logit arrays.
- 90,000 decoded labels and 4,700,000 F32 logit words.
- 470,000 descriptive logit rows; 4,700,000 exp and 470,000 log call intents.
- 90,000 baseline non-c-order rows and 630,000 fixed sample-arm comparisons.
- Zero model, optimizer, new test, checkpoint-member, native-HIA or bootstrap calls.

The word comparisons have deterministic loop bounds recorded in the plan.
Numeric call counters reserve before dispatch and distinguish partially
started work from completed rows/arrays. Interrupted intent counts are
conservative bounds rather than fabricated evidence of zero computation.

For every case, a 420000-byte row record stores seven arms times 10000 rows
with exact gate codes and flags. The six-byte record layout and flag bits
are in the plan; the original sample index is implicit in fixed ordering.
All nine such files total 3,780,000 bytes. Results, header audit, logs and
completion markers are retained within an 8 MiB diagnostic-output cap.
COMPLETE must bind the full result and the exact completed counters. It means
the fixed diagnostic finished; a strict gate FAIL is a legitimate completed
result, not an execution failure or permission to change an artifact.

The same official images are reused across seeds/models within each dataset.
Summed row counts therefore count correlated image-model pairs. No new
bootstrap, independence assumption, confidence interval or fresh-holdout
claim is introduced.

## One bounded execution, after root review

The request contains one configured Mac-to-rog-ts SSH transport and one ROG
child. The Mac process transports source/protocol bytes only. Its H request omits
cpu_quota_percent and memory_max_bytes because that host rejects these fields.
No Mac cgroup claim is made; the fixed ROG processes enforce the scientific
CPU affinity and address-space/CPU limits. A bound READY/GO
exchange prevents dispatch after an eight-second admission window.

ROG sets one CPU affinity before forking. The guard has 64 MiB address-space
and two CPU seconds; the numerical child has 448 MiB and 44 CPU seconds,
giving a combined address-space ceiling of 512 MiB on that one core. This is
not described as a cgroup memory limit. The child's cooperative/alarm budget
is 42 seconds, the independent remote hard deadline is 49 seconds from
guard entry, the Mac bound is 58 seconds and the H outer bound is 60 seconds.
A PID handle targets only the original owned child on failure or timeout.

At least 256 MiB free disk is required before source staging and again before
the diagnostic claim. The gate is not reduced to accommodate current ENOSPC.
Existing qualified Python executable/libpython identities are checked.
The implementation imports only the standard library. It inherits the existing
configured SSH environment with explicit locale/thread/isolation overrides and
uses real execv with the exact qualified interpreter and argv.

One create-only request and owner are permitted. Any failure or unknown
status preserves the original identity and partial files. It authorizes no
second execute, new route, additional candidate, relaxed gate, new alpha
or rerun of either the paper replay or full90.
