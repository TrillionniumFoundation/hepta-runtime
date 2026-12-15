# Independent necessity audit of the safe-antichain certificate

## Fixed experiment and audit scope

The original experiment is request `wsp-observable-safe-antichain-q147-one-lp-20261215-5177-v1`, frozen runtime commit `73d1f0613f751b5ccd4fbe813243227b0099b2ea`. Its source seal is `8586c76f9f8510a053aca35c5da325cf41bdd59ff1f4c341c4cc5112f9596070`. The independent audit preserves the original negative result and uses exactly its 38 positive supported rows.

The reference action scores are affine in three editable rows of 48 weights plus their corresponding biases, in WAIT/READ/REPAIR order. Thus delta has 147 coordinates. Terminal score words and the captured local H49 are fixed. The nominal box is |delta_j| <= 1/16. These are reference affine functions, not a proof that the original NumPy Actor's hidden states or floating point scores stay equal throughout the box.

The proposed full action contract fixes WAIT at the already selected iid_00 state 245, retains A outside T={tick5}, and permits any common safe action at every other state in T. Removing the fixed target would change the question: A itself is a safe policy. No conclusion covers a different positive target, a larger radius, an unseen world, or deployment.

## Original exact upper bound

For each selected row, recover its original, unrounded margin m_i and coefficient c_i directly from the parent words, local H49, legal mask, and retained terminal score words. Normalize the original positive multiplier words as exact rational numbers mu_i. Verify mu_i > 0 and sum mu_i=1.

Define beta=sum mu_i*m_i and q=sum mu_i*c_i from zero. For any delta in the nominal box:

    sum_i mu_i (m_i+c_i*delta) <= beta + (1/16)*||q||_1 = U.

If every supported comparison were nonnegative, the left side would be nonnegative. Thus U<0 excludes that closed comparison system, regardless of numerical LP status, primal residual, or approximate coefficients. A positive uniform margin is a stronger condition. This audit checks all 147 residual coordinates and the work, serialization-guard, and nominal radius bounds independently. It does not call a solver or import the producer's geometry/certificate functions.

## Which rows are necessary for the full safe-action OR contract?

Target rows are necessary closed comparisons because the fixed target must choose WAIT. Outside-T rows are necessary because the contract retains A there.

At another supported tick5 state, let S be its common safe action set and A its original action. Reconstruct S using both original normalized point laws:

    advantage_l(a) = terminal_reward_l(a)-V_A,l(s), for a terminal;
    advantage_l(a) = [sum raw_p*(V_A,l(successor)-fee)]/sum raw_p - V_A,l(s),
                      for a continuation;
    S = {legal a: advantage_l(a)>=0 for both laws}.

This is a selected one-step substitution into retained V_A, not a new value or occupancy DP. Exact selected A residuals must be zero. Original full V_A correctness is inherited from its pinned evidence; this audit does not independently recompute every original state value.

If S={A}, A-versus-unsafe closed rows are necessary. Otherwise, for each a in S except A compute

    L(A,a) = score_A(parent)-score_a(parent) - (1/16)*||c_A-c_a||_1.

If all L(A,a)>=0, A has score at least that of every safe action throughout the entire box. If a safe action w is a global score winner, then score_A>=score_w>=score_u for every unsafe u. Consequently all A-versus-unsafe CLOSED rows are necessary. This argument permits an earlier-index safe action to win a tie with A; it does not assert A remains the physical first-index winner.

The stronger first-index dominance check is reported separately: L(A,a)>0 when a<A, and L(A,a)>=0 when a>A. It is not needed to justify the closed necessity result above.

If any alternative fails the weak score dominance test, the audit records NECESSITY_UNRESOLVED, never "constraint unnecessary" or "alternative feasible." A negative isolated box minimum does not show that an alternative can win against all actions or satisfy shared-parameter constraints at other states. The report counts remaining local action options without enumerating, optimizing, or claiming feasible global branches.

Only when every positive supported row is independently proved necessary does the same U<0 certificate exclude the fixed-target full OR contract in this reference box. Otherwise the certificate remains a valid exclusion of the chosen-A-witness inner region, and the OR question remains open.

## Independence, frozen finite work, and privacy

The implementation uses only Python standard-library rational arithmetic and byte parsing. It reads the immutable original ZIP and selected H/target files; parses original INPUTS/FORWARD/VALUES for support worlds; reconstructs at most 38 hidden rows, 456 legal one-step advantages, 14,592 edge products, and 190 alternative box bounds. Incidental JSON decoding of full selected world records and the saved 4,529-row safe table is counted explicitly. It creates no model parameters.

One local attempt is allowed: one CPU, 1 GiB address space, 60 CPU seconds, inner 80-second alarm, outer 90-second hard limit. Science checks reserve five CPU seconds and three inner wall seconds for evidence. Minimum free output space is 64 MiB, output cap 8 MiB. Failure preserves original files and new partial output; there is no retry or budget expansion.

No new LP/QP, model forward, H capture, graph construction, value DP, NPZ, training, candidate, native call, or provider request is permitted. No Runtime source is built, and this standard-library audit is not Runtime Rust/native CI qualification. Full support states, H words, source edges, rational values, and branch details remain private; public reporting contains aggregate counts and the certificate scalar bound.
