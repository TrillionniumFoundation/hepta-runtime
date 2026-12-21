# Fixed-design OLS: class-contrast and logit-gauge equivalences

The actual HCSN OLS head already lies within about 7.24e-27 mean squared loss of its exact full-rank optimum. This mathematical follow-up identifies several transformations that cannot change the ideal optimal classifier: a fixed connected class-contrast quadratic loss, a per-row class-common teacher-logit shift, one global positive temperature, and an invertible feature-coordinate change applied consistently at inference.

The proof distinguishes parameter nonuniqueness from classification-function uniqueness, preserves the full-rank assumption, and does not extend real-arithmetic equivalence to arbitrary floating-point representatives. Row weights, nonquadratic objectives, regularization, constraints and new representations are different problems.

- [Complete Chinese derivation](Hepta_HCSN_Logit_Gauge_And_Contrast_OLS_20261221_ZH.md)
- [Independent static review](INDEPENDENT_STATIC_REVIEW.json)
- [Exact artifact and Library references](ARTIFACT_REFERENCES.json)

This adds no model, optimization, factorization, native execution, parameter candidate or test evaluation. The mathematical review is posthoc; it is not relabelled as the release gate of the earlier exact-residual event.
