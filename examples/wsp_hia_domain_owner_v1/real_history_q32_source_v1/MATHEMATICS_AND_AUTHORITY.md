# Exact outward Q32 and historical authority — frozen host contract v1

## Scope

This source is authored without execution. The forty-eight examples are fixed synthetic arithmetic/framing checks. They are neither actual scientific outcomes nor trusted identities. The real-history phase consumes only the completed AXIS1 native192 run and the completed accepted-local then inverse transaction. It calls only the new pure domain gate after the root supplies its completed qualification authority. It does not load the old controller, patch, NDU image, Actor, numerical framework, checkpoint into a model, value DP, distribution DP, optimizer, or solver.

The original accepted transaction changed one physical head word and restored it. Reading its complete retained containers to reconstruct that historical fact is not a new physical edit. The historical replay uses a newly created, finite research audit namespace with initial (active generation, high water, epoch, revocation) = (1,1,0,0). Those are declared audit counters, not purported production generations. No production adoption, live registry update, new crash-recovery experiment, or durable physical restoration follows from this replay.

## Directed rounding theorem

Let Q=2^32 and exact rational bounds L <= U. Define a=floor(Q L), b=ceil(Q U). Integer division in Python is floor division, including negative numerators. Therefore the encoder uses a=(L.numerator*Q)//L.denominator and b=-((-U.numerator*Q)//U.denominator). There is no binary64 intermediate.

The floor and ceiling definitions give a/Q <= L <= U <= b/Q, with a/Q > L-1/Q and b/Q < U+1/Q. Hence these are the tightest Q32 endpoints enclosing the supplied exact interval. The source verifies these inequalities with exact Fractions, including point intervals, negative fractions, and intervals straddling zero.

The gate domain is -2^55 <= a <= b <= 2^55. The physical endpoint magnitude is consequently at most 2^23. Bounds outside this domain are rejected after outward rounding; they are not clipped. An interval whose original rational order is reversed is rejected before rounding, even if coarse rounding would conceal the reversal. Exact signed endpoints are serialized with struct.pack('<q', value) after the range check; unsigned fields use an independent full-u64 check. Neither conversion masks modulo 2^64. NaN, infinity, bool, float, integer endpoints, noncanonical or unreduced fractions, truncated and duplicate-key JSON are refused at the relevant layer.

Four primary endpoints have magnitude sum at most 2^57, safely below signed64 overflow. The domain gate is allowed to prove PASS only when each primary and CVaR lower endpoint is nonnegative, each ES0 upper endpoint is nonpositive, and the sum of four primary lower endpoints is strictly positive. It proves FAIL when any primary/CVaR upper endpoint is negative, any ES0 lower endpoint is positive, or the sum of primary upper endpoints is nonpositive. Otherwise it returns UNRESOLVED. Outward rounding can lose a proof, but cannot create one when the input enclosures are valid. No acceptance threshold or epsilon is adjusted after seeing actual results.

## Meaning of the twelve real intervals

The fixed group order is iid/learned, iid/independent, ood/learned, ood/independent. The first four pairs enclose the sixteen-root mean primary gain per group; the next four enclose the actual lower-five-percent CVaR gain of the equal sixteen-root mixture; the last four enclose the corresponding ES0 change. The global primary goal is the equal mean of all sixty-four roots, so its positive sign equals the sign of the sum of the four group gains.

Primary and ES0 enclosures are reconstructed from every original native output and the fixed integer error theorem. For lower-tail CVaR, the native certificate proves only a lower bound. It must never be encoded as a zero-width actual-value interval. At the precommitted baseline quantile tau, lower CVaR satisfies CVaR(X) >= tau-E[(tau-X)+]/alpha, alpha=1/20. A validated upper bound on native LPM therefore gives a lower bound on CVaR. The real interval is [native lower bound minus baseline CVaR, exact retained candidate CVaR minus baseline CVaR]. Its upper endpoint is the exact actual value, recomputed from the original complete root distributions and frozen mixture rule; the original-native containment must be checked. The bound is ordered before Q32 encoding.

The root distributions are mixed with equal mass before the lower tail is extracted. Averaging per-root CVaRs or replacing the original five objective gates is forbidden. Original primary rewards and absolute terminal-charge risk rewards retain their original fee/roundoff distinction.

## Full evidence and identity obligations

All 67 transaction manifest members, all 26 reserve/return ledger records, all eleven 800-byte controller returns, both complete 1568-byte patch outputs, complete read-only input buffers, full unsigned64 native statuses, full parent/candidate/restored containers, persisted accepted and final states, all receipt links, original owner completion, original H terminal status, exact frozen goal recipe, and independently reaggregated root objective are required.

All 1155 native192 manifest members are required: PREPARED, RESULTS, PREPARED_CALLS, and the input/output/INTENT/RETURN/CERTIFICATE/CERTIFIED artifacts for each of 192 calls. The verifier checks packet/output extents, every original output state, original action-choice rows, exact call order and full native status, original complete owner and H authority, source closure, fixed law/actions, quantile, numerical profile, model/data identity, and reconstructed root error enclosures. It never treats the old certificate status string as sufficient evidence.

The first seventeen domain identities must be derived from the original retained bytes and exactly match the completed original controller. The seven additional identities bind actual Actor/feature source closure, original numerical profile, actual action packet order and source rows, fixed NDU objective/error theorem, original native192 certificate, original native192 H/owner/completion authority, and qualified kernel provenance including the new gate. The role-to-byte mapping is explicit and typed; SHA256 of a label is not an authority.

Hashes provide equality and tamper detection relative to an externally trusted root-pinned origin. They do not authenticate an untrusted origin by themselves. The root-pinned Git/H/owner chain remains a declared assumption. No proof of the unknown true transition law, Pocket4 production performance, or unseen holdout improvement is claimed.

## Fixed replay and failure behavior

After pure host qualification and full real-evidence validation, the future owner may invoke six new-gate calls: INSPECT using old controller1, PLAN using2, EDIT using4, VERIFY using8 plus the twelve exact outward intervals, ACCEPT using9, ROLLBACK using11. All requests carry the same full24 bindings. Real receipt digests commit to the complete source/evidence authority, operation, original controller sequence and receipt, exact interval record, previous replay receipt, and namespace.

A PASS permits ACCEPT; FAIL or UNRESOLVED requires its refusal with unchanged output and leaves the original historical acceptance visible as a separate fact. The sixth call checks the gate's rollback transition against the actual original inverse evidence. It does not execute that inverse again. Every returned byte and full64-bit status must match the independently reconstructed state transition. Any input mutation, unexpected output, missing call return, changed source, incomplete owner, timeout, or failed authority check is an indeterminate failed audit; it is never retried under another key.

## Synthetic boundary source

The fixed48 matrix includes exact +/- one quantum, thirds, half-quanta, zero crossing, both representable limits and inward neighbors, outward overflow, reversed endpoints, full-u64 bounds, signed complete words, nonfinite/typed/noncanonical rational refusal, and missing/extra/zero/noncanonical binding refusal. The author has not imported or executed this source. Qualification outcomes must be recorded by a separate authorized owner before the actual-history phase.
