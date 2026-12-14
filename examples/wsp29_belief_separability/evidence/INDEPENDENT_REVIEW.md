# WSP29: independent mathematical and source review

## Verdict and scope

No blocking source or mathematical defect was found for the declared finite-data, exact-real affine-sign problem. This is not a certificate about deployed sigmoid/argmax execution, complete-policy value, unknown laws or future data.

This reviewer read source and verified identities only: **zero checkpoint reads, model forwards, native calls, solver calls, training runs or cloud submissions**. The producer's synthetic qualification receipt was read, not rerun.

Reviewed protocol: `b962296a2cb3b0c337c99af122d5c314b5c86b77506194ded947bad69e21ea92`. Qualification: `faeaedfa331ea38b326b99b4a39b80819528e4a5329be7e498389614a05d8348`. All six scientific files match both records. The receipt reports 27 passing hand-specified checks and one four-row synthetic XOR LP, with no scientific checkpoint reads, forwards or real LP calls. This is not a completed old1004 execution.

## Exact certificate argument

Let g_i=y_i[h_i,1], interpreting every finite binary64 feature as its exact rational value. For nonempty rows, maximize t subject to g_i beta>=t, ||beta||_infinity<=1 and -1<=t<=1. Zero beta and t=0 are always feasible.

A finite actual binary64 beta with all exact margins strictly positive proves strict affine separability. Exact division by max(1,||beta||_infinity) gives a feasible normalized real direction, and capping its minimum margin at one gives a lower bound. The rescaled direction need not itself be binary64-representable: it proves real-valued existence. The supplied finite beta is already a positive strict-sign witness; no candidate is installed.

For any lambda>=0 with sum(lambda)=1, put s=sum_i lambda_i g_i. Every feasible beta,t satisfies

t <= sum_i lambda_i g_i beta = s dot beta <= ||s||_1.

Therefore U=min(1,||s||_1) is a valid upper bound. Positive U never proves nonseparability. If s=0 exactly, a hypothetical strictly positive margin vector would have a positive lambda-weighted average, contradicting s dot beta=0. This proves unbounded affine-sign impossibility, not merely unit-box failure.

The mathematical alternative is complete: if zero lies outside the convex hull of the finite g_i, its minimum-norm point u is nonzero and g_i dot u>=||u||^2>0; otherwise a convex combination equal to zero supplies the negative witness. The implemented witness recovery is intentionally incomplete and may return unresolved.

The code correctly uses Fraction checks, not small residuals or solver status. Empty rows are vacuous; failed candidates retain the universal zero lower bound. Contradictory positive/negative certificates or lower>upper cause assertions.

## Fixed-support reconstruction

Support is selected once by strictly positive max(0,-ineqlin.marginal), exact float-to-Fraction conversion and normalization; there is no adaptive threshold. The system [G_support^T;ones]lambda=[0;1] is reduced in original column order using first-nonzero row pivots. Free variables retain their initial normalized dual values. Pivot variables are back-solved once, then an independent verification requires nonnegative lambda, exact sum one and exact zero stationarity.

Inconsistent support, negative reconstructed entries or resource limits remain unresolved. No new support or free values are tried. Selected support is never expanded, though a solved entry can become zero. The field support_changed_or_retried concerns the selected support, not preservation of strictly positive final entries.

Resource limits are checked at reduction boundaries; the frozen protocol explicitly states that the 30-second reconstruction bound is not a hard external interruption deadline. This limits runtime predictability, not certificate validity.

## Labels, STOP, law and time semantics

The runner binds mother A, both original worlds, H bit hashes, legal masks and both point-graph hashes. Labels use the exact difference of stored binary64 expected terminal rewards for action5/submit1 and action4/submit0. Both submits must be legal and the exact gap nonzero. There is no epsilon or realized-trajectory label.

Complete terminal-optimal/submit-optimal sets, masks and time/context metadata remain private. Zero-gap rows receive no arbitrary direction. A pairwise terminal direction does not assert that a submit beats STOP or continuation; public interpretation must retain that limitation.

The original pinned NumpyPolicy was independently read. It maps B's logit through sigmoid to q4=1-2p and q5=2p-1, so the ideal sign of B dot [h,1] controls that pairwise direction. Finite-precision sigmoid and argmax behavior remain outside the exact affine certificate.

Learned and independent each require one shared B across both worlds. Joint requires one shared B across both law-label sets while law is not a feature. Exact same-feature/opposite-label pairs give a valid half/half witness. A same-context cross-law contradiction shows incompatibility of those oracle directions; it does not prove impossibility of a common policy meeting retained-value constraints. The protocol and outputs explicitly preserve this distinction.

Time metadata retain current tick, target tick, deadline, elapsed bits, remaining duration, pending source/due ticks and observation ticks. The event is at fixed target_tick even for early submit. It is not silently changed to current-state sign or a new physical Reset mechanism.

## Execution, privacy and claim limits

Every nonempty problem has exactly one prescribed LP, even if alias precheck already proves a contradiction. Order is learned, independent, joint; at most three calls, each limited to 30 seconds. BEFORE_SOLVE precedes each call; errors are retained without retry. Empty problems use no solver. Extra work after an alias is declared rather than adaptive search.

Protocol binds Python 3.12, NumPy 2.3.5, SciPy 1.17.0's bundled HiGHS 1.8.0/git222cce7/module SHA and one CPU affinity. Sources and qualification are checked before original baseline reconstruction. No B is installed and no candidate model forward is claimed.

The old1004 population is already exposed development data. The unit beta box is a homogeneous normalization, not a small edit budget around parent B. A positive witness may be far from the parent and has no retained-value guarantee. This diagnostic does not cover the separate new32 schedules, unknown laws or unseen outcomes.

Public outputs contain counts, scalar bounds/residuals and hashes. Full feature words, parent B, row metadata/labels and dual witnesses go to four allowlisted private gzip files. Public and private trees must be disjoint; private output cannot lie within scientific source. Original checkpoint bytes are checked after the run. A future transport must independently enforce private visibility and aggregate launch identity.

Report each problem's exact status and bounds. Keep unresolved cases unresolved; solver success, tiny stationarity or U>0 does not certify nonseparability. No full-model incapacity, policy-improvement or profit conclusion is supported.

## Source reference

[Original pinned NumpyPolicy](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/joint_deploy.py), Git blob `2932f1207d7a4a70e5eaddc976f23d088daa0de6`, 4445 bytes, SHA256 `c91ef40c484000e2a2b923425467c03fbbfb4e15a1f54856f6c850f9242c8e26`. This matches the frozen source binding. Local source identities are recorded in INDEPENDENT_REVIEW_RECEIPT.json.
