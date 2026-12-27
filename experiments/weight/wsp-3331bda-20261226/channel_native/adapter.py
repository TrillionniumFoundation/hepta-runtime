"""Readout for normalized rational weights with a priori simplex quantization coverage."""
from fractions import Fraction as F
from math import lcm
from common import D,Q,G,S,N,C,simplex
from engine import fit,scales,channel,require


def encode_inputs(records):
    require(len(records)==N,'sample count')
    rows=[]
    outside=False
    for weights,label in records:
        require(len(weights)==C and type(label) is int and 0<=label<C,'shape and label')
        ratios=[F(x) for x in weights]
        require(min(ratios)>=0 and sum(ratios)>0,'nonnegative weights')
        scale=lcm(*(v.denominator for v in ratios))
        nums=[int(v*scale) for v in ratios]
        codes=simplex(nums)
        total=sum(nums)
        outside|=any(u*total!=v*D for u,v in zip(codes,nums,strict=True))
        rows.append((codes,label))
    return rows,outside


def adapt(ops,records):
    coded,outside=encode_inputs(records)
    plan=fit(ops,coded)
    extra=81*(Q//D) if outside else 0
    err=ops.add(plan['err'],extra)
    s=scales(ops,plan['d'],err,plan['count'])
    q,bound,limit=channel(ops,plan['d'],err,plan['count'],s)
    return dict(plan,grid_err=plan['err'],grid_s=plan['s'],grid_q=plan['q'],grid_bound=plan['bound'],
                input_extra=extra,err=err,s=s,q=q,bound=bound,limit=limit)
