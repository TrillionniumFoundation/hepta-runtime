# WSP31 full-head CE/Brier outer certificate — implementation V1

**Prepared source, no new numerical execution.** The first active route is Mac to the existing rog-ts SSH alias. The unsubmitted direct H/ROG route is withdrawn; see TRANSPORT_AMENDMENT_V2.json and the two phase-specific Mac requests. This package proposes one signed LP and two exact weak-dual reconstructions for the unresolved 90-coordinate readout question. It creates no edited checkpoint.

The preceding fixed midpoint retained labels and improved split averages, but failed the original per-row CE gate. The completed fixed-ray derivative audit excludes positive real scales only on that ray. It does not exclude all directions in the head. This implementation tests necessary conditions over the whole fixed 90-dimensional box while preserving the original R, E and thresholds.

## Frozen problem

- One anchored parent, 90 editable head words in row-major 9×10 layout; the original 806-byte prefix remains untouched because no checkpoint is written.
- Original R has 6,792 rows. E is original fit row 0. Radius is exactly 1 and target margin tau is exactly 2^-20.
- Original R label closure contributes 61,128 pairwise rows; E contributes nine.
- Every R row contributes one rigorously relaxed CE tangent cut. Only an exact-real correct-class parent qualifies for its Brier tangent cut.
- One LP has 91 variables, at most 74,721 rows and a fully signed, unbounded t coordinate. No auxiliary conic x variables occur here.

The detailed mathematical proof is CE_BRIER_DERIVATION_V2.md. Brier's necessary tangent relies on quasiconvex sublevels within the true-class closed cone, one-hot labels, fixed features and an individual fixed parent threshold per row. It does not rely on global convexity of Brier. It does not apply to mean/occupancy-weighted Brier or curved hidden-layer trajectories.

## What is necessary, and what can be concluded

For an exact real gradient g with a proved coefficient enclosure, a fixed-box-safe outer cut is G*d<=s, where s includes the complete quantization/enclosure error. The class coefficient is rounded downward at 192 bits; RHS is rounded upward. Feature signs are accounted for by the exact feature L1 error factor.

The sole floating LP is used only to propose multipliers. It may round RHS and explicitly drop coefficients at or below the pinned HiGHS threshold. This numerical matrix is not described as an outer or inner domain. Solver primal feasibility, infeasibility and optimality are not mathematical conclusions.

The original exact-domain joint certificate uses nonnegative lambda, nu, mu_C and mu_B, with exact sum(lambda)=1:

q = lambda*A + nu*C - mu_C*G_C - mu_B*G_B

U = lambda*m_E + nu*m_R + mu_C*s_C + mu_B*s_B + ||q||_1

A second reconstruction sets mu_B=0, starts q again at zero, and recomputes its L1 support. It does not call a second solver. Only exact U<tau is exclusion evidence.

Per-R Brier was a secondary gate. A negative joint bound alone does not exclude the weaker original primary-only domain. The CE-only bound has its own conclusion. Failure of both bounds remains unresolved. Neither bound is a sufficient safe edit, a machine-F64 exclusion or a guarantee about NDU/trading returns.

## Source map

| File | Responsibility |
|---|---|
| common.py | Fixed counters, rational bit cap, regular-file identities, create-only evidence and byte caps |
| exact_intervals.py | 64th-order rational exponential enclosure, outward squares, probability and gradient intervals, dyadic cuts |
| retained_inputs.py | Exact frozen R/E reads and reuse of all 16 independently audited parent witnesses |
| joint_problem.py | Original rational coefficients/RHS and the explicitly separate floating proposal matrix |
| proposal_adapter.py | One pinned HiGHS call, exact model/options readback, absent Hessian |
| exact_duals.py | Two exact weak-dual reconstructions from the one returned multiplier vector |
| full_head_once.py | Single-attempt resource/input gates, orchestration, failure preservation and public/private outputs |
| stage_sources.py | Metadata-only create-only staging, hash identities and AST compilation without import/execution |
| RUN_PLAN.json / RUN_REQUEST.json | Exact budget, source bindings, route and single scientific invocation |
| ERROR_PATHS.md / TRANSPORT.md | Explicit unresolved paths and collection/dispatch boundaries |

## Cost and reuse

The plan reuses existing private caches and all 16 audited exact-parent probability witnesses, including the previously nonpositive row. It needs at most 67,760 new rational exponential enclosures, 6,777 new parent-affine row products including E, 6,792 CE cuts and up to 6,792 Brier cuts. No original model forward, backpropagation, training, test read, candidate encoding or covariance calculation occurs.

The scientific ceiling is one CPU, 4 GiB, 1,800 seconds internally and 2,400 seconds at the host. The only LP is capped at 600 seconds and is not started after elapsed time 1,080 seconds. All limits are ceilings, not target run durations. Existing results and qualifications are not rerun.

Metadata staging is a separate non-scientific request. Root review, publication, successful unchanged-input/runtime/space admission and a separate GO are required before the one science dispatch. The prepared package itself supplies no such GO. Sources and metadata are public; row-level evidence, solver vectors and parameters remain private.

Failure accounting now separates load_fixed_dispatch_started from fixed_inputs_assembled_successfully. A failed call without a return is never described as zero attempted input work. This narrow correction changes no mathematical gate, budget, input or solver logic.
