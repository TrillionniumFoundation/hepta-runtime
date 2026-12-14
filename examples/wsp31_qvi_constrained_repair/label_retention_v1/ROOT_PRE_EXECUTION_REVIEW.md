# Root review of the fixed label-retention successor

PASS for the bounded offline experiment. This review is not an actual model edit or quality result.

The root fetched all 22 immutable blobs and verified every byte count and SHA256. All source and qualification-evidence hashes in the frozen protocol match. Source seal: d3703b762a6e23421931e434a3d7a49a042bb016cb8dc24aa4df7a7d030be6ff. Science protocol: a6226b3b8fa3036094586efbe627f1c886d27b6dc2ae1c3cd2391aba0cf9716d.

## Mathematics and implementation

For C delta >= r, A delta >= t-m, nonnegative lambda with sum one, nonnegative nu, and a radius-rho infinity box, the checked bound is lambda.m - nu.r + rho ||lambda A + nu C||_1. The implementation retains the exact original nonzero retention RHS and exactly normalizes clipped multipliers.

The LP uses free signed t and downward-rounded RHS only to propose a point. Its unchanged 90-coordinate point must satisfy every original exact fixed-tau row and box before QP. The reported t is audited separately. A floating residual in t does not invalidate a feasible fixed-tau point; no parameter repair or retry occurs.

The QP uses upward-rounded proposal RHS. Acceptance certifies original exact RHS and the exact difference of reloaded F64 words, plus the physical box and first-argmax tie rule. A valid nonnegative dual gap <= 2^-30 is required. Nonzero gap is a conditional suboptimality bound, not an exact optimum; squared distance to the unique optimum is bounded by twice the gap. Parent mixing remains disabled.

The baseline loader hashes all four private members before deserialization and checks original rows, labels, baseline metrics/word hashes, original exact-affine qualification and selection. The candidate-only budget refuses baseline forwards and undeclared parents or phases.

The same candidate reports original gates, primary gates adding each split's mean CE/Brier nonincrease, and a secondary protected-row Brier gate. Secondary failure does not select another candidate. All numerical comparisons use zero epsilon and acceptance requires the original full model oracle.

## Qualification and limits

The root read the qualification source, seal, wrapper and 13 passing checks. Its one solver attempt contains two tiny LP and two tiny QP calls, 0.8252078420046018 seconds recorded execution wall time, zero actual model/checkpoint/data/native calls and no reported failure. An earlier wrapper failed reading vanished scratch before Popen; the same immutable source was restored and the failed preparation retained. The root did not rerun the qualification.

Existing upstream implementations remain SHA-bound and unchanged. The separate transport and private-input identity still need admission before the unique science run. Development is optimization data. Failure in the closed exact-affine domain does not exclude all machine-only label-preserving edits. A finite-fixture success would not prove unseen quality, general NDU optimality, full HIA forward execution or production adoption.

## Fixed actual budget

At most two LP attempts, two conditional QP attempts, four solver calls, two complete conditional candidate evaluations, 236 batches, 14,988 examples and 1,800 seconds inner wall time. Zero baseline recomputations, BP, test examples, target reselection, parameter retries or live writes.
