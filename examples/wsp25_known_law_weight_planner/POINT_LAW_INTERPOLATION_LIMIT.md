# Two point laws do not certify transition interpolation

This is a mathematical counterexample, not a measured fit53 defect.

Use a finite DAG with states r, c, b, g. Terminal rewards at b and g are -1
and 0; there are no fees. Both policies act identically at c: go to b with
probability q and to g with probability 1-q. The baseline stops at r for 0.
The candidate goes from r to c with probability 1-q, or to g with probability
q. Every transition entry is affine in q, so q in [0,1] describes the entrywise
interpolation of the endpoint transition models.

Both policies have V(c)=-q, V(b)=-1, V(g)=0, so their difference at these
states is zero. At r the candidate minus baseline value is -q(1-q).

| q | Root difference | Difference at c, b, g |
|---|---:|---:|
| 0 | 0 | 0 |
| 1 | 0 | 0 |
| 1/2 | -1/4 | 0 |

Every-state retention therefore holds at both endpoints and fails at their
midpoint transition model. This uses no rounding, cycles or omitted states.
Choosing one complete endpoint model once per episode is a different model:
it retains correlations from that choice and gives zero expected root
difference here. It is not equivalent to using averaged transition rows.

Thus wsp25's two known-model acceptance does not establish coverage of their
transition interpolations. Wsp21's interval guard provides a separate
conditional enclosure, whose actual-model containment must still be justified.
