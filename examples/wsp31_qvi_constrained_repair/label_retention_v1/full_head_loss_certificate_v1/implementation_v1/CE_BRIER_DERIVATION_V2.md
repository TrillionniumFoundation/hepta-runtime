# Full 90-word repair: necessary CE/Brier cuts, safe majorizers and audit-ready duals

Revision 2: adds the independently checked correct-label Brier quasiconvex result. The earlier inference from global nonconvexity alone is withdrawn.

Status: pure mathematical proposal. No new retained-data scan, derivative array, covariance, solver call, parameter edit or model evaluation has been performed for this document. Earlier single-ray results do not imply infeasibility of this 90-dimensional domain.

## 1. Fixed scope and notation

The next unresolved parent is trained_anchored_folded. Keep its original protected set R (6,792 rows), original target E (fit original row 0, nine class comparisons), physical radius rho=1 and tau=2^-20. Retain the head's row-major 9-by-10 layout, 90 F64 words, and immutable first 806 bytes. Do not reselect R, E or a parent using a new result. The raw parent's existing label-closure exclusion is separate; it needs no repeated solve.

For retained feature phi_i=(h_i,1), let F_i map the vectorized head edit d in R^90 to v_i=F_i d in R^10. Let z_i=F_i theta be the exact rational product of stored feature and parent words. Define P=I-11^T/10. Adding a constant to every logit changes neither CE nor Brier.

Define
\[
 \ell_i(z)=\log\sum_j e^{z_j}-z_{y_i},\qquad
 f_i(d)=\ell_i(z_i+F_i d)-\ell_i(z_i).
\]
These are exact-real functions, not the saved floating-point CE words. A separate family anchored at saved machine-logit words is possible, but must not be substituted into this head-based definition.

Let m_E+A d be the nine exact target margins and m_R+C d the 61,128 protected pairwise margins. The closed label relaxation is m_R+C d>=0; original first-max additionally requires strict positivity against smaller-index rivals. That strict rule remains an actual gate. A closed-domain exclusion is valid for its stricter subset; closed feasibility is not a label-retention certificate.

The frozen primary rule includes protected labels and per-row CE, fixed-target correction and split mean CE/Brier. Per-R Brier was a separate secondary gate; both layers remain separately reported. The derivations below also provide sufficient per-row Brier protection. They do not substitute a mean loss for either per-row requirement.

## 2. CE gives a convex full-head constraint

Writing p_i=softmax(z_i),
\[
 g_i=F_i^T(p_i-e_{y_i}),\qquad
 \nabla^2 f_i(d)=F_i^T J(p_i(d))F_i,\quad
 J(p)=\operatorname{diag}(p)-pp^T\succeq0.
\]
Thus each f_i is convex in all 90 head coordinates. Its supporting plane gives
\[
 f_i(d)\ge g_i^T d.
\]
Consequently f_i(d)<=0 implies g_i^T d<=0. These cuts are NECESSARY, not sufficient.

There is a sharper boundary warning. If P F_i d is nonzero, softmax has strictly positive class probabilities at every finite point, so the directional variance is strictly positive. Therefore
\[
 f_i(d)>g_i^T d\quad\text{when }P F_i d\ne0.
\]
A genuinely CE-safe finite edit must then have g_i^T d<0. An ordinary QP that only imposes g_i^T d<=0 may return an active face g_i^T d=0 with nonconstant logit change; that point necessarily fails real CE. Do not repair this problem by adding an arbitrary strict epsilon and calling the resulting infeasibility a global exclusion.

There are nontrivial CE descent directions on R: where all original true-class margins are strictly positive, increasing the parent's logit scale decreases every protected CE. That observation alone says nothing about the originally incorrect E, the radius-one box, or simultaneous target repair. It is a theoretical direction, not a newly evaluated candidate.

## 3. Signed LP and a checkable exclusion certificate

Choose rigorously valid necessary rows G d<=s for CE, as constructed below. The outer relaxation is
\[
 \max_{d,t}t,\quad
 A d+m_E\ge t1,\quad C d+m_R\ge0,\quad
 G d\le s,\quad \|d\|_\infty\le\rho.
\]
It contains every edit satisfying the corresponding exact-real CE and label constraints.

For any lambda>=0 with 1^T lambda=1 and any nu>=0, mu>=0, define
\[
 q=\lambda^T A+\nu^T C-\mu^T G,\qquad
 U=\lambda^T m_E+\nu^T m_R+\mu^T s+\rho\|q\|_1.
\]
Every feasible point has t<=U. Proof:
\[
 t\le\lambda^T m_E+\lambda^T A d
 =\lambda^T m_E+q d-\nu^T C d+\mu^T Gd
 \le U.
\]
Hence an exactly certified U<tau excludes the entire stated 90-dimensional REAL outer domain. This is a new possible theorem; no such number has yet been computed. U>=tau means that this certificate does not exclude the domain. Neither a solver status nor a rounded LP point replaces the bound.

Use nonnegative rational multipliers with the lambda simplex identity enforced exactly. Recompute q and U from the ORIGINAL rational coefficient/RHS construction, never from a solver's rounded/upward-relaxed model. A numerical LP supplies proposals for multipliers; the independent arithmetic validates the actual certificate. No minimum-gap or optimum claim is needed for weak duality.

## 4. Rigorous cuts despite irrational softmax gradients

### 4.1 Interval-gradient outer cuts

If a rational ghat_i and a proved e_i satisfy ||g_i-ghat_i||_1<=e_i, then on the fixed box
\[
 g_i^T d\le0 \ \Longrightarrow\
 \widehat g_i^T d\le\rho e_i.
\]
Thus G_i=ghat_i, s_i=rho e_i is a sound outer cut. A floating gradient with zero RHS is not sound unless its rounding error is explicitly handled. The original observed F64 CE cannot be silently installed as an exact-real baseline constant.

### 4.2 Fenchel cuts with exact rational probabilities

An alternative avoids irrational stored coefficients. Choose any rational probability vector r_i>=0, sum r_i=1. For H(r)=-sum r_j log r_j,
\[
 \log\sum_j e^{u_j}\ge r^T u+H(r).
\]
This follows from nonnegativity of KL(r||softmax(u)). Let
\[
 a_i(r)=F_i^T(r-e_y),\quad
 k_i(r)=\operatorname{KL}(r||p_i).
\]
Then
\[
 f_i(d)\ge a_i(r)^T d-k_i(r).
\]
If a rational upper enclosure K_i>=k_i is certified, CE feasibility implies
\[
 a_i(r)^T d\le K_i.
\]
The coefficients are now exact rational products and K_i is the explicit slack. Such a cut can be weaker than the exact tangent, but never stronger through unrecorded rounding.

A valid construction uses a certified lower entropy H_lo(r) and upper parent CE ell_hi:
\[
 K_i=\ell_{\rm hi}(z_i)+z_{iy}-r_i^Tz_i-H_{\rm lo}(r_i).
\]
The identity is KL(r||p_i)=ell_i(z_i)+z_iy-r_i^Tz_i-H(r). Certified intervals must imply K_i>=0; a tiny negative computed value is a failed enclosure, not a reason to use a negative RHS. Rational zero probabilities use the exact convention 0 log 0=0.

A fixed rounding rule can form r from parent probability intervals: take dyadic floor components on a predeclared grid, put the remaining mass into a predeclared largest-probability class with deterministic tie handling, and certify r>=0 and sum r=1 exactly. This is not a new model query or a learned gradient step. No such vector has been computed for the full R set yet.

Substituting these rows into Section 3 yields
\[
 U=\lambda m_E+\nu m_R+\sum_i\mu_i K_i+
 \rho\left\|\lambda A+\nu C-\sum_i\mu_i a_i(r_i)^T\right\|_1.
\]
This is a valid convex/Fenchel dual exclusion certificate for the full CE-constrained head domain, including arbitrary rational probability choices. Baseline exact softmax with K=0 recovers tangent cuts. Other probabilities give other supporting planes. Weak duality holds without assuming Slater conditions, solver convergence or zero gap. No finite set of planes is claimed to characterize the full CE set exactly.

## 5. Sufficient CE bounds: genuine inner domains

For J(p)=diag(p)-pp^T, each absolute row sum is 2p_j(1-p_j)<=1/2. Since J is symmetric positive semidefinite and annihilates 1, v^T J v<=(1/2)||Pv||_2^2. Integrating the second derivative along the segment gives
\[
 f_i(d)\le g_i^Td+\frac14\|P F_i d\|_2^2.
\]
Thus
\[
 g_i^Td+\frac14\|P F_i d\|_2^2\le0
\]
for every protected row is SUFFICIENT for exact-real per-row CE nonincrease. With interval gradients it is enough to impose
\[
 \widehat g_i^Td+\rho e_i+\frac14\|P F_i d\|_2^2\le0.
\]
This conservative form can exclude the origin due to interval slack; failure of this inner approximation is not infeasibility of the original domain. Componentwise error bounds multiplied by |d_k| are less conservative and vanish at the origin.

There is also a range bound. Let D_i=max_j(v_ij)-min_j(v_ij). A variable supported on [a,b] has variance at most (b-a)^2/4: E[(X-a)(b-X)]>=0 implies Var(X)<=(E X-a)(b-E X)<=(b-a)^2/4. Therefore
\[
 f_i(d)\le g_i^Td+D_i^2/8.
\]
Each upper bound separately defines a convex sufficient domain. Taking the pointwise minimum gives a valid candidate bound but must not be mislabeled a convex constraint. Pick one formulation in advance, or certify a candidate using either without changing candidate selection.

These constraints are convex quadratic constraints (or SOC-representable range/epigraph constraints). The current HiGHS adapter supports an ordinary QP with linear constraints and a quadratic objective; it is NOT an implementation of this QCQP. A bounded LP/QP using only necessary cuts can plan a proposal, but requires a separate exact quality certificate and the original actual gates. Infeasibility of a conservative sufficient problem proves only that its chosen inner domain is empty.

One may form linear sufficient bounds on a fixed logit-change box, using x^2<=B|x| when |x|<=B. That yields an LP inner domain with absolute-value auxiliaries. It is generally loose; its rejection is not a full-head exclusion. No data-dependent shrinkage schedule is licensed by this proposal.

## 6. Brier: nonconvex, with a proved global safety bound

Let B(z)=||p-e_y||_2^2, p=softmax(z), and
\[
 b_i=2F_i^TJ(p_i)(p_i-e_y).
\]
Brier is not globally convex in logits or weights. For ten classes with the nine non-target probabilities equal, write p=p_y:
\[
 B=\frac{10}{9}(1-p)^2,\qquad
 \frac{d^2B}{dz_y^2}=\frac{20}{9}p(1-p)^2(3p-1).
\]
This curvature is negative for p<1/3, including correctly classified configurations where p_y=1/5 exceeds each other probability 4/45. Global function nonconvexity does NOT decide whether a fixed-label sublevel set is convex. In this task a separate restricted-domain theorem supplies a valid Brier necessary cut.

### 6.1 Correct-label Brier sublevels are convex in logits

Fix y and the closed correct-label cone K_y={z:z_y>=z_j for every j}. Put x_j=exp(z_j-z_y) for j!=y, S=sum x_j and Q=sum x_j^2. On K_y, 0<x_j<=1 and
\[
 B(z)=\frac{S^2+Q}{(1+S)^2}.
\]
For fixed beta>=0 its sublevel in x is
\[
 \|(S,x)\|_2\le\sqrt{\beta}(1+S),\qquad 0\le x\le1.
\]
This is an SOC inequality with affine right side, hence a convex set. Moreover
\[
 \frac{\partial B}{\partial x_j}
 =\frac{2(S+x_j+Sx_j-Q)}{(1+S)^3}\ge0,
\]
because Q<=S on [0,1]^(K-1). The sublevel is therefore downward closed inside this box.

For z^0,z^1 in K_y, x_j(t)=exp((1-t)(z_j^0-z_y^0)+t(z_j^1-z_y^1)) is at most (1-t)x_j^0+t x_j^1 by convexity of exp. If both endpoints are in the beta sublevel, their arithmetic x-combination is in that convex sublevel, and downward closure puts x(t) in it as well. Thus each Brier sublevel is convex when restricted to K_y: Brier is quasiconvex there, even though the function need not be convex.

Take beta=B(z^0). If the candidate is in K_y and B(z^1)<=B(z^0), the entire segment has B<=B(z^0). Differentiating at t=0 from the right proves the NECESSARY condition
\[
 b_i^Td\le0.
\]
This conclusion needs the parent itself in the exact-real K_y. Saved floating argmax membership alone does not prove that premise. Verify all original rational margins m_R for the row. If any cannot be certified nonnegative, omit ONLY that row's Brier necessary cut (or report unresolved); retain the row in R and retain all its original label and CE constraints. First-index strictness remains a separate gate. Equality in this Brier cut must not be given CE's strict-convexity interpretation.

### 6.2 Exact conic formulation of the protected Brier core

For fixed beta, introduce auxiliary x_j satisfying
\[
 \exp(z_j-z_y)\le x_j\le1,\qquad
 \|(\sum x_j,x)\|_2\le\sqrt{\beta}(1+\sum x_j).
\]
These are convex exponential-cone and SOC constraints. They are exactly equivalent to correct-label Brier<=beta: the reverse implication uses downward closure, and the forward implication chooses x_j=exp(z_j-z_y).

Consequently the protected CE/Brier/label feasibility core, together with linear E and box constraints, has a convex conic representation. This does NOT make Brier a globally convex function. It also does not cover the original split mean Brier over previously incorrect rows, F64 rounding, or state-dependent NDU returns. The current ordinary HiGHS QP is not this exponential-cone/SOC solver. Interval treatment of beta and sqrt(beta) is required for numerical inner/outer conic representations.

### 6.3 Joint and CE-only duals must remain distinct

For eligible exact-correct parents, a rigorously enclosed Brier gradient yields outer cuts G_B d<=s_B just like CE. With mu_C,mu_B>=0,
\[
 q=\lambda A+\nu C-\mu_CG_C-\mu_BG_B,\quad
 U_{CB}=\lambda m_E+\nu m_R+\mu_Cs_C+\mu_Bs_B+\rho\|q\|_1.
\]
U_CB<tau excludes the stricter ideal joint per-row CE+Brier domain. Because per-R Brier was secondary in the original gate, that alone is NOT a CE-only primary exclusion.

A single joint LP can also supply a separate valid CE-only certificate by setting mu_B=0 and recomputing q and U with the same lambda,nu,mu_C. Call it U_C_dropB. This requires no second solve. Publish both exact bounds and their scopes; only U_C_dropB<tau supports CE-only exclusion. Neither bound has yet been computed.

The global second-order bound below remains useful for a sufficient inner domain and for rows outside the quasiconvex premise.

A useful global bound follows directly. Along a logit direction v, put m=sum p_j v_j, w_j=v_j-m, V=sum p_j w_j^2 and D=max v-min v. Then
\[
 p'_j=p_jw_j,\quad p''_j=p_j(w_j^2-V),
\]
\[
 B''=2\sum_jp_j^2w_j^2+
      2\sum_j(p_j-1_{j=y})p_j(w_j^2-V).
\]
The first term's magnitude is at most 2V<=D^2/2. Also |w_j^2-V|<=D^2 and
\[
 \sum_j|p_j-1_{j=y}|p_j
 =p_y(1-p_y)+\sum_{j\ne y}p_j^2
 \le1-p_y\le1.
\]
Thus
\[
 |B''|\le\frac52D^2\le5\|Pv\|_2^2.
\]
Taylor's integral remainder gives the global enclosures
\[
 b_i^Td-\frac52\|PF_i d\|^2
 \le B(z_i+F_i d)-B(z_i)
 \le b_i^Td+\frac52\|PF_i d\|^2.
\]
Alternatively the remainder is bounded by 5D_i^2/4.

The upper inequality gives a conservative convex SUFFICIENT constraint for per-row Brier nonincrease. Without the correct-label premise, the lower inequality gives the global necessary condition
\[
 b_i^Td\le\frac52\|PF_i d\|^2,
\]
which is not a linear convex cut. On eligible correct-label rows, Section 6.1 gives the stronger necessary condition b_i^T d<=0. On the fixed box, D_i<=2rho||phi_i||_1 gives the weaker valid linear necessity b_i^Td<=5rho^2||phi_i||_1^2. It can be very loose and is not proposed as the first numerical filter. Gradient-enclosure slack must still be included if b_i is approximated.

Accordingly, a CE-only outer exclusion already excludes every stricter CE-and-Brier repair, without inventing Brier convexity. If that exclusion fails, Brier needs its own safe upper certificate and actual gate.

## 7. Direct candidate certificates can avoid logarithms

For one fixed proposed edit d, exact-real CE retention is equivalent to
\[
 \sum_j e^{z_{ij}+v_{ij}-v_{iy}}\le\sum_j e^{z_{ij}}.
\]
Choose a common M at least both maxima; then all exponents after subtracting M are nonpositive. An upper enclosure for the left sum below a lower enclosure for the right sum is a sufficient certificate. A lower left sum above an upper right sum certifies violation. Overlap is unresolved, not an epsilon pass. Equal arguments can be shared/cancelled exactly; d=0 need not be rejected due to independent interval widening.

For Brier, bound candidate probabilities with the positive normalizer enclosure. A safe upper bound is (1-p_y,lo)^2+sum_{j!=y}p_j,hi^2, with interval endpoints intersected with [0,1]. Compare it to a proved lower bound of parent Brier. This is conservative because probabilities are correlated; ambiguity is retained.

These are certificates for one already chosen vector. They do not authorize searching scales, editing additional rows, changing the target or substituting a different candidate after failure. Exact-real per-R certificates also do not guarantee the frozen split mean CE/Brier gates over originally wrong rows; those original gates remain independently required.

## 8. Physical F64 and actual-machine boundaries

Every necessary or sufficient theorem above first concerns the stated real affine domain. A serialized candidate must be re-read, and d must be Fraction(new word)-Fraction(parent word), rather than a solver displacement.

Even with unchanged state parameters, the saved feature oracle and a fresh full forward must retain their original identity check. Rounding of the head product and of exp/reduction/log separates mathematical CE from the actual gate. No universal BLAS/libm error claim follows from a few matching examples or the prior ray audit.

If proved bounds satisfy ||z_machine(d)-(z+Fd)||_infinity<=eta_i(d) and machine-CE arithmetic error<=r_i(d), then real CE is 2-Lipschitz in logit infinity norm. A sufficient machine comparison against the parent is
\[
 f_i(d)+2(\eta_i(d)+\eta_i(0))+r_i(d)+r_i(0)\le0.
\]
Conversely machine CE retention implies the relaxed real condition
\[
 f_i(d)\le2(\eta_i(d)+\eta_i(0))+r_i(d)+r_i(0).
\]
Only a uniform proved envelope over the candidate domain may be used to inflate an outer LP's RHS and claim machine-domain exclusion. Such an envelope has NOT been established here. Without it, a negative dual remains explicitly an ideal-real-domain exclusion, while actual candidates still require exact serialization and original machine gates.

Likewise, convexity must not be attributed to the discontinuous map d -> round64(theta+d). Small real edits can leave all F64 words unchanged. None of the old single-ray results excludes every physical head edit.

