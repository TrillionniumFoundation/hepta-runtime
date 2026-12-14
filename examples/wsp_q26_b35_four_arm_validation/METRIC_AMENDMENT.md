# Pre-execution metric correction, v2

The original unexecuted v1 protocol and 23-check toy qualification are retained without change. Root source review identified that fields named Brier were computing squared error against the soft posterior target. No actual four-arm checkpoint forward, LP, native call, candidate construction or scientific attempt occurred under v1.

For a prediction p and law posterior y, the v2 metric definitions are:

- Soft-target squared error: (p-y)^2.
- Expected Bernoulli Brier for one binary probability: E[(p-Y)^2 | state] = (p-y)^2 + y(1-y), with Y distributed as Bernoulli(y).
- The convention that sums errors for both classes is twice the reported expected Bernoulli Brier.

Both probability and truth must be in [0,1], with equal nonempty extents. All-state, root, fixed-baseline-occupancy and own-policy-occupancy versions retain their exact named weights. The variance term y(1-y) cancels in between-arm differences only when the state weighting is identical. It does not generally cancel when each arm uses its own policy occupancy.

Existing fields containing brier retain their prior numerical meaning and are explicitly labeled compatibility aliases for soft_target_squared_error. Explicit soft_target_squared_error and expected_bernoulli_brier fields are reported in parallel. The common comparison still uses score-implied exact p=(Fraction(stored q5)+1)/2. Secondary direct returned-belief summaries for only the new arms also report both definitions. The top-level per-arm score summary preserves and labels the legacy alias.

Only finite_value.py and run_four_arm.py change among the twelve original Python sources. No forward, action selection, graph value, occupancy, parameter mapping, cache, runtime budget or candidate changes. qualify_brier_amendment.py and freeze_brier_amendment.py are new metadata/control sources. The original qualifier is not rerun.

The amendment qualification is Fraction-only. It checks p=y=1/2 gives soft error zero and expected Brier 1/4; a two-state example shows different own occupancies change the variance contribution even when both predictions are calibrated; domain and extent rejection, compatibility aliases, runner fields and source identities are also checked.

All pre-execution budget fields describe planned counters expected on a future successful measurement. They are not observations of completed work. Actual scientific counters remain zero until the separately authorized single request executes. v1 source is never authorized for science after this amendment.
