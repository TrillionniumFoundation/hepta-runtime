# Revision 2: correct-label Brier necessity

The earlier unpublished mathematical draft, blob ae925077201af4cddeff9a264d1691f4e628463b, SHA b8bac194ae844debc4b1cca203fc163c8077339298e8aacc4a8d3c88a67e93e0, inferred too much from Brier's global nonconvexity. That inference is withdrawn. It did not affect any executed experiment: all full-head work remains purely theoretical, and the completed ray certificates used CE convexity.

The corrected proposition was independently checked algebraically after root review: on the true-class-max logit cone, fixed Brier sublevels are convex. In x_j=exp(z_j-z_y), the sublevel is SOC-convex and downward closed on [0,1]. Exponential convexity carries logit segments into that downward-closed sublevel. Therefore a label-preserving endpoint with Brier no larger than its exact parent must satisfy the first-order necessary inequality b_i*d<=0.

Required qualification: the parent row must be proven in the exact-real correct-class cone. Saved floating argmax does not alone prove this. An uncertified row loses only the proposed Brier necessary cut; it stays in R, in CE/label constraints and in all actual gates. First-index strictness is still separate.

The global negative-curvature example and second-order absolute bound remain correct. They remain useful outside the restricted premise and for conservative sufficient constraints. The corrected core also gives an exact exponential-cone/SOC representation of protected fixed-level Brier feasibility; it does not assert global convexity of the Brier function, whole-split mean Brier, physical F64 behavior or NDU returns.

The proposed single LP now contains CE and eligible Brier outer cuts. It yields two separately scoped rational bounds from the same multipliers: joint CE+Brier and CE-only with Brier multipliers set to zero. Because per-R Brier was originally secondary, joint exclusion must not be called primary-only exclusion.

No new data scan, derivative calculation, covariance, model, solver or candidate was executed to prepare the correction.
