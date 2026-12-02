# Native normalized endpoint factor partial evaluation

## The transformation

The old admitted endpoint is
E(raw,s) = intersect(raw_band(raw) * F(ell(s),m(s),6,0), [0,1]).
Here ell is the last successful observation tick, m is the history length, raw_band is the exact existing raw ± 2^-41 outward construction, and F is the existing NormalizedLaw::factors implementation. This profile evaluates F once for every ell in 0..6 and m in 0..3, producing 28 pairs of F64 words (448 bytes), and replaces that expression by a read of the corresponding two words.

This is partial evaluation of a fixed model's analytic circuit. It changes no network weights, score policy, posterior formula, branch law, state history, interval rounding, or additive reward. It is not a new model-capability result or the implementation of First-Passage/Reset.

The table has private fields and no Deserialize implementation. Its only constructor calls the old factors function after Engine::new, numerical_admission and NormalizedLaw::new. Caller-supplied constants, environment reward values and proof claims are not accepted as a cache.

## Domain and arithmetic proof

The old history check establishes 0 <= ell <= 6 and 0 <= m <= 3 before raw numerical validation. It checks successful observation order, current-at-due source/tick constraints, observation bit and exact reliability words. The cached endpoint calls that same function first. Its raw finite/nonnegative validation, raw +/- error operations, next_down/next_up, nonnegative lower bound, Band::multiply and final simplex intersection preserve the original order and operands.

The factors function is evaluated by the same compiled Rust implementation, on the same a,b,c_min,c_max words and integer arguments. Under fixed round-to-nearest and gradual underflow, each successful computation has the same pair of result words. There are no alternative reduction orders, pow library substitutions, reciprocal approximations or fused operations in the rewrite. The cache removes repeated execution; it does not replace the expression by a real-algebraically equivalent formula.

NormalizedLaw admission bounds every row endpoint between 1-2^-30 and 1+2^-30. The longest power is 6 for transition mass and 3 for the endpoint observation mass. All intervening positive products and divisions are near one; even a deliberately loose outward bound [0.99,1.01] contains every intermediate result. Thus no overflow, underflow, zero denominator or empty factor interval can arise when precomputing any of the 28 cells for an admitted model. Precomputing cells not later used does not introduce an additional legal-model failure. Raw probability errors still occur only after history validation and in their original order.

This arithmetic claim is conditional on the frozen implementation and execution environment. The new profile explicitly requires Linux FE_TONEAREST and retains the existing gradual-underflow numerical admission. No fast-math build is admitted. Code and loader identities are separate evidence from the theorem.

## What qualification demonstrates

Synthetic controls compare all 28 cells across row-bound corners and a raw-word boundary grid, including signed zero, subnormal/normal boundaries, raw error boundaries, 0.5 adjacent words, raw mass above one, huge finite words, NaN, infinities and invalid history/exponent cases. Both successful words and error strings/precedence must match. In particular, the old positive raw mass above one is not clamped before normalization.

The separate native research audit takes the already captured original 131-run public schedules, full States, raw endpoint words and historical verifier-band words. It authenticates checkpoint/public bytes, reruns native admission, validates State-key digests/duplicates, and computes the old endpoint and cached endpoint for each row. Both must match every historical band word. It executes no encoder, head, model action search, optimizer or Bellman DP. External raw traces are arithmetic reference inputs only; this audit cannot itself certify full causal graph coverage or current policy quality.

The planned evidence budget remains the previously disclosed 128 schedules and 59,256 captured States, at most 65,536 rows, at most 8,192 per world. The native kernel has its own 30-second cooperative deadline; any mismatch or unexpected failure preserves its prefix and does not change the historical expected words. This source is frozen separately from 77a24/1ea/08. None of their completed results is relabeled as this program's execution.

## Costs and deployment boundary

The candidate pays 28 factor evaluations once per immutable model cache, a 448-byte table and one table read per endpoint evaluation. The uncached reference pays one factor evaluation per endpoint call. The qualification additionally pays 28 uncached table checks and one uncached reference endpoint per row. Those verification costs are reported separately; they are not production inference savings.

For a cache reused across R endpoint calls, a cost comparison has the form
28*c_build + R*c_lookup + ownership_and_dispatch_cost - R*c_old_factor.
The signs and magnitudes are unpriced until actual calibrated resource prices and cache lifetime are bound. A single trajectory may have too few calls to amortize construction. Wall time of the audit, which includes both versions and native admission, is not an estimate of the incremental policy cost.

No active serving pointer, production cache owner, actual NDU price or candidate quality gain is established by this arithmetic profile. If this kernel is later integrated into the terminal-permutation program or a finite agent plan, that integration requires its own source identity, owner lifecycle and cost account. Original all-state gross value evidence remains separate from any all-state net noninferiority claim.
