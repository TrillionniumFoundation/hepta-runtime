# Exact certificate for the one retained anchored LP ray

## Scope

This proposal analyzes only the already retained 90-coordinate direction from the completed anchored LP. The original frozen run remains REACHABILITY_UNRESOLVED. No LP, QP, model, new baseline, new target, new direction, checkpoint serialization or CE/Brier evaluation is permitted.

All eight input files are fixed by path, byte count and SHA256 in RAY_PLAN.json. They comprise the original anchored parent, retained baseline and selection, retained LP return, original case report, and the three frozen mathematical/source references. The R set has 6792 rows and E is the same original row 0. The radius remains 1 and tau remains 2^-20.

## One-dimensional exact reduction

Let theta be the original physical head, delta the first 90 F64 values of the retained LP return interpreted as exact Fractions, and lambda lie in [0,1]. For each protected comparison, let m = c theta and d = c delta. Its original closed-label condition is

\[
m+\lambda d\ge 0.
\]

For each target comparison the condition is

\[
m_E+\lambda d_E\ge \tau.
\]

Both are instances of a + b lambda >= 0. If b > 0, this contributes a lower bound lambda >= -a/b. If b < 0, it contributes an upper bound lambda <= -a/b. If b = 0, it either contributes no restriction (a >= 0) or proves this ray empty (a < 0). Ratios, comparisons and all row products use Fraction arithmetic; no tolerance is introduced.

The physical box contributes both 1 + lambda delta_k >= 0 and 1 - lambda delta_k >= 0 for every coordinate. Together with 0 <= lambda <= 1, all 61319 scalar inequalities define exactly an interval [L,U], or the empty set. All coefficients and endpoints are rational.

The interval is nonempty exactly when every constant inequality is valid and L <= U. In that case its exact midpoint (L+U)/2 is selected once and checked against every original inequality. This is a deterministic analytic witness; there is no grid search or repeated candidate choice. If the interval is empty, that excludes this single ray only, not the entire physical head domain.

## The zero-margin obstruction

Original retained-label qualification gives m >= 0 for every protected comparison. When d < 0, the row imposes lambda <= m/(-d). A small violation at lambda=1 with m>0 can therefore admit an exact contraction. When m=0 and d<0, that row instead forces lambda <= 0. Because the fixed E is originally wrong and tau>0, lambda=0 cannot satisfy all target constraints; this zero-margin obstruction can therefore make the fixed ray empty.

This is a statement about the original exact inequalities. A negative slack is never declared feasible because its magnitude is small.

## First-max and floating-point boundaries

The closed domain permits ties. The exact first-max rule requires a strictly positive protected margin against lower class indices and a nonnegative margin against higher class indices. The one midpoint witness is separately checked for this rule. If the interval is a single point, a strict tie may still fail even though closed feasibility holds.

The witness is a rational real-valued head update. It is not an encoded F64 checkpoint. Converting theta + lambda delta to actual F64 words may change feasibility and would require a separately frozen serialized-delta certificate and real model gates. No such encoding is performed here. Neither exact label retention nor existence of this ray witness proves CE/Brier preservation, minimum norm, NDU optimality or out-of-sample quality.

## Bounded implementation and evidence

The implementation uses only Python standard libraries. It inventories the 16 retained NPZ members and decodes exactly 10 cached arrays: features, labels, original row IDs, predictions and correctness for fit and development. It does not deserialize logits, CE or Brier arrays, import NumPy/SciPy/HiGHS, invoke an oracle or fetch data.

It assembles 61128 protected comparisons and 9 target comparisons once, evaluates the original direction once, intersects those bounds with 180 box inequalities and the two scale bounds, and checks at most one midpoint witness. It must reproduce all 16 original negative protected rows, zero target violations, zero box violations and the original exact minimum slack before producing a certificate.

Private evidence contains every original negative protected row's identity, exact m, exact c delta, original slack, zero-margin flag and sparse coefficients; all nine target comparisons; all 90 coordinate identities and both box constraints; and the endpoint supports. Public evidence reports hashes, counts, the rational interval and witness summary, and the separate exact first-max outcome. It exports no checkpoint or model parameter array.

Limits are one CPU, 512 MiB, an inner 120-second arithmetic deadline and an outer 180-second host limit. The output directory is create-only. A failure or unknown launch is observed under its original identity; it is not resubmitted or used to change the old scientific result.
