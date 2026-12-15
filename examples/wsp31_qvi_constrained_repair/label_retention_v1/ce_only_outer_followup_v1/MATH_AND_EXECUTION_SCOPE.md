# Independent CE-only continuation after the joint full-head certificate

Status: frozen-source proposal, **no execution authorized by this document**. The original full90 experiment, its one joint LP, its two certificates and its source remain unchanged. This continuation has a different request and output directory. Publication and a separate root GO precede its only possible dispatch.

## 1. Scientific question and provenance

The previous complete experiment returned a joint CE+Brier upper bound of approximately -0.09470498794855589, while setting its Brier multipliers to zero and rebuilding the CE-only bound gave approximately 4.263131636413024. Only the former was below the original target margin tau = 1/1048576. These preserved values are read from the immutable public RESULTS, not recomputed while preparing this source.

The previous joint exclusion does not answer whether the original primary CE-only necessary domain is empty. Brier per-row constraints belonged to the stricter secondary analysis. This registered followup first asks whether an exact reweighting of the old CE dual already answers the CE-only question; only if it does not, it runs one independently assembled CE-only LP.

Inputs are the already retained 54 R_ROWS JSONL.gz chunks, TARGET, the old CE-only certificate, the old multiplier witness and the old public RESULTS. Every compressed chunk and small file has a fixed byte count and SHA-256. The old RESULTS binds the member identities; its source, plan and original proposal hashes are also fixed. No checkpoint, NPZ, training data, test data or private archive is copied or reopened. No original scientific module is imported.

The retained row records already contain exact affine features and parent logits, exact pairwise margins, 256-bit outward exponential intervals and 192-bit conservative CE cuts. This continuation reuses the **saved original CE cuts and RHS**, checks their geometry and recorded error propagation, and does not recompute probabilities, exponentials, gradients or parent matrix products. Their scientific provenance remains the preserved producer and the separately reported independent root audit. The new exact certificate is independent of the new floating LP's numerical feasibility; this is not a claim of a fresh independent exponential or checkpoint verification of all rows.

## 2. Fixed necessary domain

Let delta have 90 coordinates, with the original row-major 9-feature by 10-class physical head layout, and let rho = 1. The same protected set has 6,792 rows, chosen in the earlier actual baseline. E remains original row ID 0, true class 8. Neither R nor E is reselected.

For each original protected row and competitor, let C be the true-class minus competitor coefficient row and m_R its original margin. For the target let A contain its nine corresponding coefficient rows and m_E its margins. Let G and s be the saved CE-cut coefficients and original conservative RHS.

The signed-t outer problem is

    maximize t
    C delta >= -m_R
    A delta - t 1 >= -m_E
    G delta <= s
    -1 <= delta_k <= 1.

It has exactly 61,128 R rows, 9 E rows, 6,792 CE rows, 67,929 total rows and 91 variables. No Brier rows are passed to this independent LP.

The R inequalities are the closed necessary relaxation of the original first-index argmax rule. A feasible point in this closed domain need not preserve a lower-index tie in actual first-argmax execution. Only exclusion of the larger closed domain is used as a conclusion.

CE is convex along this fixed affine head. Exact per-row CE nonincrease implies that row's derivative at the parent, applied to delta, is nonpositive. The saved cuts conservatively enclose those necessary halfspaces throughout the radius-one box. They are not sufficient CE or quality gates. Original split mean CE/Brier gates remain additional restrictions; they are not relaxed, evaluated or replaced in this certificate-only continuation.

All conclusions concern ideal-real softmax on the frozen affine head, with the original coefficient provenance. They do not establish an exclusion theorem for F64 model execution, nonlinear hidden-state edits, arbitrary checkpoints, NDU control, held-out generalization or trading returns.

## 3. Original-exact weak dual

For any lambda >= 0 with sum(lambda) = 1, nu >= 0 and mu >= 0, put

    q = A^T lambda + C^T nu - G^T mu
    U = lambda dot m_E + nu dot m_R + mu dot s + rho ||q||_1.

For every point of the exact necessary domain,

    t <= lambda dot m_E + (A^T lambda) dot delta
      = lambda dot m_E + q dot delta - nu dot C delta + mu dot G delta
      <= lambda dot m_E + nu dot m_R + mu dot s + rho ||q||_1
      = U.

Thus exact U < tau excludes any target-margin repair satisfying this ideal-real necessary domain. A non-excluding U does not establish primal feasibility, a successful edit or full-space impossibility.

The LP supplies only a multiplier proposal. Its negative row-dual entries are replaced by zero and all roles are divided by the exact positive sum of the E weights. Every normalized value is a Fraction of the returned finite F64 word. An absent positive E normalizer leaves the attempt unresolved.

The original coefficient rows and RHS are used to reconstruct q from zero, then its L1 support and all RHS terms are recomputed exactly. Neither a floating optimum, a small residual, a solver feasibility flag nor an epsilon substitution can replace this calculation.

## 4. Cheaper exact prefix: a dual multiplier family

The old CE-only witness has one E multiplier equal to one, no R multipliers, and exactly three nonzero CE multipliers, at protected ranks 2002, 2319 and 2829. Their immutable coefficients occur in chunks 015, 018 and 022. The old 67 Brier multipliers are read as part of the preserved witness but are not used.

Define a = A^T lambda, g = G^T mu, m = lambda dot m_E and s0 = mu dot s. The program first rebuilds a, g, m, s0 and q = a - g from the retained target and these three CE rows, then requires exact agreement with the preserved CE-only q, RHS terms and L1 bound. This consumes at most 288 coefficient visits. It does not rerun the old root audit.

For every sigma >= 0, scaling the nonnegative CE multiplier vector by sigma produces another valid weak dual:

    U(sigma) = m + sigma s0 + rho ||a - sigma g||_1.

Here sigma is **a dual multiplier**, not a model weight, candidate damping factor or new edit scale. The model never changes.

Since s0 >= 0, U is convex and piecewise linear on the nonnegative real axis. Its finite breakpoints are the nonnegative ratios a_k/g_k for g_k != 0. On the last unbounded interval its slope is s0 + rho ||g||_1, which is nonnegative. If g is nonzero, the slope is strictly positive; if g is zero, the minimum is attained at zero. Therefore a minimum is attained at zero or at one of those breakpoints. There are at most 91 distinct candidates including zero.

The program evaluates every registered candidate exactly, then takes the smallest sigma among equal exact minima. The complete private vertex table, a, g, selected q, RHS terms and scaled multipliers are retained. The optimum is only over this one-dimensional dual family; it is not a claim about the full dual optimum.

If this exact minimum is below tau, the program finishes with a CE-only outer-exclusion certificate and calls no new LP. If it is not below tau, the independent CE-only LP is the sole registered next step. Any input-identity, coefficient or reconstruction failure stops unresolved instead of bypassing the prefix. No support, precision, target, radius or branch rule is changed after looking at a result.

Only three gzip chunks are initially decoded, 384 rows total. If needed, the remaining 51 chunks are each decoded once; the initial 384 light row records are retained in memory. The complete run therefore decodes at most the original 6,792 rows, with no repeated chunk read.

## 5. Independent LP and fixed budgets

The numeric matrix is assembled from the original exact rows. A nonzero coefficient with abs(float(exact)) <= 1e-12 is omitted only from the **multiplier-proposal matrix**. Original omitted magnitudes are recorded. This approximate matrix is not asserted to be an inner or outer domain. Any valid certificate still uses the original exact coefficients and RHS.

The copied qualified adapter retains full actual model, option, CSC word, bound and absent-Hessian readback before its one possible HiGHS run. The only solver-option change from the preserved full90 adapter is the preregistered time limit from 600 to 120 seconds. Threads = 1, simplex, fixed seed and tolerances remain fixed. No new tiny solver qualification or old qualification rerun is scheduled.

| Work or resource | Fixed ceiling |
|---|---:|
| Remote scientific attempts | 1 |
| Actual ROG CPU affinity | 1 CPU |
| Child address space | 1,984 MiB |
| Guard address space | 64 MiB |
| Total address-space ceilings | 2 GiB |
| Scientific wall window | 300 s |
| New HiGHS calls | 0 or 1 |
| One HiGHS call wall option | 120 s |
| Latest LP dispatch from controller entry | 150 s |
| Child CPU ceiling | 320 s |
| Remote guard hard wall ceiling | 340 s |
| Mac transport / H outer ceilings | 350 s / 360 s |
| Latest Mac bound GO | 12 s |
| Minimum free disk before staging and arithmetic | 256 MiB |
| Private / public output ceilings | 64 MiB / 8 MiB |
| Compressed row chunks opened | at most 54, each once |
| Cached R rows decoded | at most 6,792 |
| Cached E rows decoded | 1 |
| Original margin consistency checks | at most 61,137 |
| Dual scale vertices / norm-coordinate visits | at most 91 / 8,190 |
| Proposal coefficient visits | at most 1,711,755 |
| Independent exact-dual coefficient visits | at most 1,711,746 |
| New exponential or gradient enclosures | 0 |
| New checkpoint / NPZ reads | 0 |
| QP / BP / training / model or baseline forwards | 0 |
| Test rows / new target / serialized candidate | 0 |

No LP may begin after 150 seconds. A timeout, incomplete multiplier vector, missing target normalizer, exact integer cap, disk failure or missing evidence finalization returns unresolved and preserves the parent. The source does not increase its budget or retry.

## 6. One existing transport route, no new platform layer

The request uses the existing H Mac owner, /usr/bin/python3 and configured SSH alias rog-ts. A single shlex.join-quoted remote argv invokes the already qualified ROG Python. The source-only stdin envelope contains the five local Python sources and RUN_PLAN. Private input bytes remain at their existing ROG paths.

The Mac H request omits unsupported cpu_quota_percent and memory_max_bytes fields. CPU affinity and actual RLIMIT_AS / RLIMIT_CPU are set on ROG before the scientific execv. A separate bounded guard retains an original-child PID handle and enforces the external deadline. The Mac process transports bytes and records its own deadline; it is not claimed to impose ROG cgroup resource limits.

The ROG directory is created with exist_ok=False and the source/payload claim is fsynced before READY. Source and plan hashes are checked, followed by a bound GO. A child-dispatch intent is fsynced before the sole fork/execv. The guard retains all source, logs and partial evidence on failure. Unknown state is observed only through the original request and owner; no new key, reroute, retry or repeat scientific launch is authorized.

## 7. Failure accounting and result interpretation

The controller separately records cached_load_dispatch_started, cached_prefix_assembled_successfully and all_6792_cached_rows_assembled_successfully. A failure during loading cannot be described as zero input arithmetic merely because an object did not return.

The adapter increments its real h.run count immediately before the call. A dispatch intent without an actual h.run remains distinguishable. Errors preserve an explicit stage and partial counters. The outer watchdog, source-only ownership claim and original output directory remain even if final JSON creation is interrupted.

A COMPLETE or exit-zero marker states that the fixed steps were observed and evidence finalization completed; it does not mean a model was improved. The possible scientific conclusions are an exact CE-only ideal-real outer exclusion or UNRESOLVED. Accepted candidate is always false, parent retained is always true, and all previous full90 results remain untouched.

Public evidence contains only scalar bounds, counters, scientific scope and source/input identities. Private evidence contains the original-space q vectors, normalized multipliers, dual-family vertex table, solver proposal and failure traceback. Public Git publication must not include those private coefficient artifacts.

## 8. Static review of root sparse certificate audit

The companion root audit source blob 4c79b1b70ba2954499a8ee742e3584171c70d2f8 and plan blob ff0b608d38ee30add0229e0eeae50c489b466dfe were read in full. No mathematical or source-code blocking error was found in the declared scope.

In particular, its degree-48 positive Taylor remainder starts with term 49 and bounds following ratios by r/50; reciprocal endpoints are reversed correctly, and all reduced-argument and squared intervals are rounded outward at 384 bits. Its probability and Brier derivative intervals, exact CE/Brier RHS domination, checkpoint-bound 71-row affine reconstruction, signed dual reconstruction and both exact L1 upper bounds are consistent. This review is static only: no audit, exponentials, checkpoint arithmetic, source import or solver was executed here.

This observation does not substitute for the actual audit receipt and does not extend its 70 selected protected-row scope to an independent verification of every unused cut.
