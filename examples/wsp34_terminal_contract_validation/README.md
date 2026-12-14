# WSP34: exact terminal-contract validation

## Actual result

The single frozen attempt completed successfully: all 28 selected states satisfy
the complete three-action terminal contract, with 56/56 exact zero-STOP checks,
56/56 antisymmetry checks and 28/28 exact certificates for each of the randomized
regret, deterministic regret and maximin payoff objectives. The 1,004-state scan
materialized six arrays; no checkpoint/model/native/optimizer/edit call ran.

[Observed result](OBSERVATION.md) retains the source and execution identities.
[Root independent exact audit](evidence/ROOT_EXACT_EVIDENCE_AUDIT.json) read all ten
members of the 13,009-byte private archive and independently recomputed primal
and dual checks from all 28 retained private records. It did not rescan original
states. Private values remain private; the audit source is included.

[Exact static-law counterexamples](../wsp19_checkpoint_research/reference/ROBUST_NDU_LAW_COUPLING.zh-CN.md)
show why these pointwise optimal probabilities cannot be called a global NDU
optimum or a realizable shared-weight edit. Whole-policy visitation, state
information and parameter coupling require separate validation.

## Original source-publication status

This is a separately frozen follow-up to the completed WSP33 diagnostic. Its
single allowed scan checks all 28 opposite-law states with no continuation action
in the unchanged WSP30 1004-state snapshot. Source preparation and root static
review are complete; actual scientific scans at this publication are **zero**.

[Protocol](PROTOCOL.md) binds the original snapshot, WSP33 source, protocol and
results. [Root review](ROOT_STATIC_REVIEW.json) records the independent source and
mathematical checks. The 60-second unique host attempt is allowed only after this
source publication has been read back at its exact commit.

For each selected state, the program verifies the legal set {STOP, submit0,
submit1}, zero STOP payoff and exact antisymmetry of submit expected rewards under
both stored laws. When the submit1-minus-submit0 gaps are a > 0 and -b < 0, it
checks exact primal and dual certificates for randomized minimax regret ab/(a+b),
deterministic three-action regret min(a,b,max(a,b)/2), and maximin expected terminal
payoff zero. These are different objectives. A nonzero regret lower bound does
not imply a negative robust payoff, and pointwise certificates do not lower-bound
every full policy because earlier decisions can change visitation.

All exact states, rewards and action probabilities remain in the retained private
certificate archive. Public evidence contains counts and hashes. The runner makes
zero checkpoint, model, optimizer, native or parameter-write calls. It does not
materialize hidden arrays and cannot install an edit. The original WSP28 failure
and WSP29 frozen inputs remain unchanged.
