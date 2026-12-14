"""Independent exact-rational interval and small global-vertex oracles."""
from fractions import Fraction as F
from itertools import product

def bounds(row):
    lo,hi=row.rhs_lower,row.rhs_upper
    for term in row.terms:
        corners=[a*d for a in (term.coefficient_lower,term.coefficient_upper)
                        for d in (term.delta_lower,term.delta_upper)]
        lo-=max(corners)
        hi-=min(corners)
    return dict(lower=lo,upper=hi,accepted=lo>=row.margin)

def vertex_bounds(row):
    if len(row.terms)>4:
        raise ValueError("independent global vertex oracle is restricted to four terms")
    choices=[tuple(a*d for a in (t.coefficient_lower,t.coefficient_upper)
                         for d in (t.delta_lower,t.delta_upper)) for t in row.terms]
    values=[b-sum(items,F(0)) for b in (row.rhs_lower,row.rhs_upper)
                                for items in product(*choices)]
    lo,hi=min(values),max(values)
    return dict(lower=lo,upper=hi,accepted=lo>=row.margin)

