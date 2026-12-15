# Exact Brier loss ordering for a single changed logit

This symbolic addendum strengthens the sufficient Brier statement in THEORY.md.
It executes no data, model, solver, bootstrap or new example.

Assume finite real logits, K>=2, a fixed one-hot true class y, and exactly one
changed logit z_c <- z_c+d. All other logits, temperature and normalization
must remain fixed. CE has already been proved strictly increasing in d for
y!=c and strictly decreasing for y=c.

For y!=c, it is enough that y is a largest UNCHANGED logit:
z_y >= z_j for every j not equal to c. This includes every initially correct
first-index prediction, and also some initially incorrect predictions whose
only stronger competitor is c. The unchanged-logit order persists for all
finite d, even when the changed row crosses the true row.

Write s=p_c, q=p_y, and Q=sum_j p_j^2 at any such d. Every unchanged probability
is at most q, so

    Q <= s^2 + q*(1-s).

Consequently

    d B_y / d z_c = 2*s*(s+q-Q)
                 >= 2*s^2*(1-s+q) > 0.

The final inequality is strict because 0<s<1 and q>0. Thus wrong-row Brier
is strictly increasing on the ENTIRE real d-axis under this fixed competitor
ordering. For y=c, the existing unconditional derivative bound is

    d B_c / d z_c <= -2*s*(1-s)^2 < 0.

Therefore, on the initially correct protected set, the exact mathematical CE
and Brier changes have identical signs for every finite single-logit shift:
wrong row: sign(d); true row: -sign(d); equality iff d=0. This is stronger
than merely proving that a CE-safe edit is Brier-safe. No damping approximation
or correct-cone assumption along a harmful positive segment is required.

## Operational meaning

If actual retained F32 logits are finite and the other K-1 columns are
unchanged, their values are exact dyadic inputs. First-index source correctness
and the changed-coordinate order can then classify both exact-softmax CE and
Brier changes using comparisons, without evaluating exp or log. A conservative
implementation may require bit identity of unchanged columns. Signed zeros
remain mathematically equal.

The certified object is the mathematical softmax/Brier applied to the retained
logit values. It is not the final rounded Torch loss, an unobserved exact H*W
path, arbitrary hardware arithmetic, or all future inputs. If other columns
change, or y is not a largest unchanged row, the wrong-row Brier conclusion
is UNRESOLVED by this theorem; the CE one-row equivalence still has its own
stated assumptions. Multirow edits require a different argument.

Any diagnostic on the already disclosed nine-case test logits is posthoc
analysis of fixed historical evidence. It must not change candidates, scales,
epochs, selection, or test-set status, and cannot become a fresh holdout.
