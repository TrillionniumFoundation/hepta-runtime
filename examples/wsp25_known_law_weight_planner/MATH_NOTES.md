# Joint action and affine-weight planning on a finite known-law DAG

This explanatory file was reconstructed after local scratch loss. It does not
change the exact recovered scientific source or frozen protocol.

Keep H, Belief, terminal scores and legal actions fixed. One Delta in R^147
is shared across both worlds. Each state has one legal-action onehot z shared
across the two laws. Use the search box R=1/16-2^-32 and editable-score margin
m=2^-16. For a selected action a versus b, write the exact affine difference
d+c^T Delta. Its box minimum is d-R||c||_1. With

    M=max(0,m-d+R||c||_1),
    c^T Delta-M z >= m-d-M,

z=1 enforces the margin and z=0 imposes no further box restriction. Fixed
terminal comparisons instead eliminate losers under the original score and
smallest-index tie rule. The positive margin restricts the actor family;
the unchanged baseline is not assumed feasible under this restriction.

For each law, compute rational all-policy bounds backwards through the DAG:

    L_s=min_a [r_sa+sum_t p_sat(L_t-fee_sat)],
    U_s=max_a [r_sa+sum_t p_sat(U_t-fee_sat)].

Every child's index must exceed s; probabilities are nonnegative and sum to
one for nonterminal rows. Backward induction gives L_s<=V_s<=U_s for every
legal policy. For an action, denote its expressions using child L/U by l_sa,
u_sa. If u_sa<V_s^A under any known law, selecting that action cannot satisfy
retention; its shared z may be set to zero. Equality is not pruned. The old
all-action bounds remain valid after this pruning. The baseline's own action
cannot be removed by this value-only pruning.

Let e_sa(V)=r_sa+sum_t p_sat(V_t-fee_sat). The constraints

    V_s-e_sa(V)<=(U_s-l_sa)(1-z_sa),
    e_sa(V)-V_s<=(u_sa-L_s)(1-z_sa)

are inactive for unselected actions and enforce Bellman equality for the
selected action. Acyclicity and onehot z make V the full policy value. Impose
V_s>=V_s^A at every state under each law; maximize the mean of four roots.
In exact arithmetic this is a MILP formulation of optimization in the stated
margin/box/fixed-feature/two-law class. It is not unrestricted NDU optimization.

The actual SciPy/HiGHS search uses binary64 coefficients. Its status, bound
and gap are numerical information, not a formal optimality or infeasibility
certificate for the rational problem. There is one predeclared 120-second
search; no incumbent means no candidate. No repairs or another solve are
authorized by this scientific protocol.

An incumbent is serialized and executed by original complete NumpyPolicy.
Acceptance requires exact non-Q preservation, actual coordinate increments
within 1/16, the earlier Frobenius cap, all predicted actions matching z,
actual editable margin at least 2^-17, and exact Fraction nonnegative full
value change at every old state in both laws. The half-margin gate is an
explicitly weaker arithmetic admission condition, not a proof that the
accepted result lies in the exact m-margin class. Accepted candidates remain
isolated development artifacts.

The old guard policy is only a fixed comparator; unless it also satisfies
the current box/margin conditions, its value is not a feasible lower bound
for this optimization. Two successful point-law checks do not cover their
transition interpolations: see [the counterexample](POINT_LAW_INTERPOLATION_LIMIT.md).
