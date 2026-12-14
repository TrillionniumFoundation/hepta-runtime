# Bounded retained-ray CE runner: implementation and error paths

## Frozen scientific proposal

This runner implements PROTOCOL_PROPOSAL.json SHA-256 ec9fe33725676af1fa968d0350926092febdd76adea2795bbaa6fd08bdfcea6c. The proposal and its derivation are retained byte-for-byte. No new numerical work has run during implementation. Static AST parsing and compilation did not import the module, call its functions, decode a retained array or evaluate an exponential enclosure.

The source uses only Python's standard library. It imports no NumPy, SciPy, Torch, HiGHS, subprocess or network module. Existing Python 3.12.16 and libpython identities are bound before retained inputs are interpreted.

## Exact selection and input work

All nine original input files must match their existing byte counts and SHA-256. Source, plan, proposal and derivation identities are checked before the diagnostic. Every input is read from its fixed path with regular-file and stable-read checks.

The witness IDs are sorted from the existing fit protected_ce_increases list. Exactly the smallest 16 IDs are selected before derivative calculation. Their original protected-set membership and target exclusion are checked using the retained selection. Their row IDs, labels, correct flags and predictions are subsequently checked against sparse reads of the bound NPZ.

The NPZ inventory must contain the original 16 members and satisfy the fixed expansion cap. Only the six stated fit payloads are decompressed. Only the 16 selected rows are numerically decoded from each payload. The original negative-row JSON is parsed as retained evidence; old losses are not recomputed. No raw training-input loader, original oracle or new baseline is invoked.

The source explicitly reads RAY_CERTIFICATE.json through its arithmetic_result wrapper. It does not confuse that public receipt with the inner certificate object.

## Arithmetic implementation

The 90 head words are read little-endian from byte offset 806 of the 1,526-byte original parent. The first 90 retained LP col_value entries form the direction. Stored F64 words become exact Fractions. The existing LP t coordinate is not a weight or direction coordinate.

Each selected feature gains one bias coordinate. The source performs one 9-by-10 exact parent product and one exact direction product per selected row. The two intercept conventions then use the same exact direction but separate intercept vectors and private witness files.

The exponential argument is always z_j minus the exact maximum intercept. For a negative argument, the code computes a positive reduced r in [0,1], a degree-64 Taylor sum and its positive geometric-tail bound. Positive reciprocals give the negative-exponential enclosure. The reciprocal order is 1/(S+tail) for the lower endpoint and 1/S for the upper endpoint.

Floor and ceiling use integer division on the grid 2^-256. Both endpoints are rounded outward before the first square and after every square. Squaring is monotone on the nonnegative interval. Intersection with [0,1] uses the already established nonpositive argument, not a numerical tolerance. The exact-zero argument has interval [1,1].

Signed direction contrasts choose the correct lower/upper exponential endpoint. The numerator lower bound must be strictly greater than zero. The normalizer interval has lower bound at least one because one shifted logit is exactly zero. Quotient bounds use all four numerator/positive-denominator endpoint combinations. A positive row's reported derivative lower bound is also checked equal to numerator_lower/denominator_upper.

No floating exp or log is used. No extra precision, new row, target, direction or lambda is selected after observing a result. All 16 selected rows are attempted under both conventions even when an earlier row has a positive certificate.

## Explicit limits

| Work | Maximum |
|---|---:|
| Selected rows | 16 |
| Exact parent-logit rows | 16 |
| Exact direction-logit rows | 16 |
| Family derivative rows | 32 |
| Exponential enclosures | 320 |
| Taylor polynomial terms per enclosure | 65 |
| Tail bounds per enclosure | 1 |
| Range-reduction halvings / squares per enclosure | 16 / 16 |
| Dyadic precision | 256 bits |
| Rational numerator/denominator bits | 131,072 |
| Fit NPY payloads opened | 6 |
| Numerical rows decoded per payload | 16 |
| CPU / memory | 1 / 512 MiB |
| Inner diagnostic / host timeout | 120 / 180 seconds |

Counters record attempts, successful completions and unresolved work separately. A zero exponential argument uses the exact identity and consumes no Taylor terms. The overall caps still apply.

No model, solver, gradient, checkpoint encoding, official-test evaluation, new scale, or parameter write is available.

## Error paths and claim discipline

| Condition | Preserved outcome |
|---|---|
| Wrong source/path or pre-existing attempt | Exit before new scientific work; do not overwrite or remove an earlier attempt. |
| Bad input identity, schema, runtime or row membership | Record an incomplete controller; no derivative substitution. |
| Range-reduction or rational-bit limit on a fixed row | Save UNRESOLVED_NUMERIC_BOUND for that row/family, preserve any partial class intervals, continue only the remaining fixed pool. |
| Sign interval includes zero | Save UNRESOLVED_SIGN_INTERVAL; do not increase precision. |
| Certified nonpositive derivative | Report that derivative bound; do not infer ray feasibility. |
| All fixed records finish but no positive witness | Family remains UNRESOLVED_FIXED_POOL_NO_POSITIVE_WITNESS. |
| At least one positive witness, completed controller | Certify only that intercept family's ideal-real-ray CE obstruction. |
| Unexpected error, timeout or interrupt | Keep completed witness files and counters; mark all aggregate family claims unresolved/incomplete. Individual saved evidence remains available for later audit. |
| Final evidence write failure | Print an explicit finalization failure, retain every existing file, exit nonzero; no cleanup or replacement attempt. |
| Unknown host result | Observe the original job only; do not resubmit. |

The private witness file is written and read back before its identity enters the public summary. Each complete private file uses file fsync followed by parent-directory fsync. This is evidence-write behavior, not a promise about every possible storage or host failure.

The scientific timer is cancelled only after scientific work has stopped; finalization then performs evidence serialization and hashing under the still-active 180-second host limit. No further derivative work occurs during finalization.

An unexpected global failure suppresses aggregate ray-exclusion claims even if a completed private row contains a positive bound. This prevents an incomplete controller from being mislabeled as a completed certificate run. The saved row is not erased.

## Outputs and interpretation

Private records contain the fixed row identities, features, exact intercepts and direction products, all class exponential intervals, outward-squaring traces and signed derivative bounds. Public records contain only operation counts, statuses, file identities and positive derivative lower bounds; they do not contain row IDs, logit vectors, features or head words.

Two family statuses are always reported separately. The result permanently retains the prior CACHE_PRIMARY_GATE_REJECTED midpoint and REACHABILITY_UNRESOLVED LP statuses. accepted_candidate remains false, no candidate is serialized, and the original parent remains retained.

Even a positive certificate for both ideal families does not exclude every F64-encoded checkpoint, a different 90-dimensional direction or another quality contract. No machine-logit/loss rounding bridge or whole-head infeasibility claim is implemented.
