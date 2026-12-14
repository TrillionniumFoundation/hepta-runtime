"""Exact certificates for homogeneous finite-data affine separability.

A finite binary64 candidate is treated as its exact real value. Numerical
optimizer status and small stationarity residuals are never impossibility
certificates. All full witnesses are intended for private evidence output.
"""
from fractions import Fraction as F
import hashlib
import json
import math
import struct
import time

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)

def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()

def rows(features,labels,width):
    if len(features)!=len(labels) or not 1<=width<=49:
        raise ValueError("invalid feature/label extent")
    result=[]
    for x,y in zip(features,labels,strict=True):
        if len(x)!=width or any(not isinstance(v,F) for v in x) or x[-1]!=1:
            raise ValueError("explicit Fraction augmented features ending in one required")
        if type(y) is not int or y not in (-1,1):
            raise ValueError("strict labels must be integer -1 or +1")
        result.append(tuple(y*v for v in x))
    return result

def check_rows(G,width):
    if not 1<=width<=49 or any(len(r)!=width or any(not isinstance(v,F) for v in r) for r in G):
        raise ValueError("invalid exact G")
    return True

def dot(a,b):
    return sum((x*y for x,y in zip(a,b,strict=True)),F(0))

def alias_groups(features,labels):
    groups={}
    for index,(x,y) in enumerate(zip(features,labels,strict=True)):
        groups.setdefault(tuple(x),{-1:[],1:[]})[y].append(index)
    conflicts=[]
    for group in groups.values():
        if group[-1] and group[1]:
            pair=tuple(sorted((group[-1][0],group[1][0])))
            conflicts.append(dict(pair=pair,negative_indices=group[-1],
                positive_indices=group[1],opposite_pairs=len(group[-1])*len(group[1])))
    conflicts.sort(key=lambda item:item["pair"])
    return conflicts

def positive(G,beta,width):
    check_rows(G,width)
    if beta is None:
        return dict(available=False,strict_positive=False,normalized_lower_exact="0",
            lower_basis="universal zero beta and t=0"),None
    if len(beta)!=width or any(not math.isfinite(float(v)) for v in beta):
        return dict(available=False,strict_positive=False,normalized_lower_exact="0",
            lower_basis="universal zero beta and t=0",reason="nonfinite_or_wrong_extent"),None
    stored=tuple(float(v) for v in beta)
    exact=tuple(F(v) for v in stored)
    margins=[dot(row,exact) for row in G]
    if not margins:
        return dict(available=True,vacuous=True,strict_positive=False,
            normalized_lower_exact="1",lower_basis="empty constraints"),dict(beta_exact=[str(v) for v in exact])
    minimum=min(margins);scale=max(F(1),max(map(abs,exact)))
    good=minimum>0
    lower=min(F(1),minimum/scale) if good else F(0)
    bits=struct.pack("<"+"d"*width,*stored)
    public=dict(available=True,strict_positive=good,minimum_margin_exact=str(minimum),
        positive_rows=sum(v>0 for v in margins),zero_rows=sum(v==0 for v in margins),
        negative_rows=sum(v<0 for v in margins),actual_beta_in_unit_box=scale==1,
        exact_normalizing_scale=str(scale),normalized_lower_exact=str(lower),
        lower_basis="exactly scaled actual binary64 beta" if good else "universal zero beta and t=0",
        beta_binary64_sha256=hashlib.sha256(bits).hexdigest(),
        signed_margin_vector_sha256=digest([str(v) for v in margins]))
    witness=dict(beta_binary64_hex=[struct.pack("<d",v).hex() for v in stored],
        beta_exact=[str(v) for v in exact],margin_exact=[str(v) for v in margins],
        normalization_scale_exact=str(scale))
    return public,witness

def verify_lambda(G,weights,width):
    check_rows(G,width)
    if len(weights)!=len(G) or any(not isinstance(v,F) for v in weights):
        raise ValueError("explicit full exact lambda required")
    nonnegative=all(v>=0 for v in weights);total=sum(weights,F(0))
    stationary=[sum((weights[i]*G[i][j] for i in range(len(G))),F(0)) for j in range(width)]
    l1=sum(map(abs,stationary),F(0))
    normalized=nonnegative and total==1
    certified=bool(G) and normalized and l1==0
    return dict(nonnegative=nonnegative,sum_exact=str(total),normalized=normalized,
        stationarity_l1_exact=str(l1),stationarity_exact_zero=l1==0,
        unbounded_nonseparability_proved=certified,
        normalized_upper_exact=str(min(F(1),l1)) if normalized else "1",
        upper_basis="unit-box support function" if normalized else "t<=1 cap only",
        lambda_sha256=digest([str(v) for v in weights]),
        stationarity_sha256=digest([str(v) for v in stationary]),
        support_count=sum(v!=0 for v in weights))

def alias_witness(G,pair,width):
    if len(pair)!=2 or pair[0]==pair[1] or any(not 0<=i<len(G) for i in pair):
        raise ValueError("invalid alias pair")
    weights=[F(0)]*len(G)
    for i in pair:weights[i]=F(1,2)
    report=verify_lambda(G,weights,width)
    if not report["unbounded_nonseparability_proved"]:
        raise ValueError("claimed alias is not an exact negative certificate")
    return report,weights

def normalized_marginals(marginals,count):
    if marginals is None or len(marginals)!=count:
        return None,dict(status="unavailable",normalized_upper_exact="1")
    if any(not math.isfinite(float(v)) for v in marginals):
        return None,dict(status="nonfinite",normalized_upper_exact="1")
    weights=[max(F(0),-F(float(v))) for v in marginals]
    total=sum(weights,F(0))
    if total==0:
        return None,dict(status="zero_mass",normalized_upper_exact="1")
    weights=[v/total for v in weights]
    return weights,dict(status="exactly_normalized_clipped_binary64_dual",
        unclipped_mass_exact=str(total),support=[i for i,v in enumerate(weights) if v>0],
        lambda_sha256=digest([str(v) for v in weights]))

class ReconstructionLimit(Exception):
    pass

def reconstruct_once(G,initial,width,limits):
    """One fixed-support exact RREF; free coordinates keep the initial values."""
    check_rows(G,width)
    if len(initial)!=len(G) or any(not isinstance(v,F) or v<0 for v in initial) or sum(initial,F(0))!=1:
        raise ValueError("exact normalized nonnegative initial dual required")
    support=[i for i,v in enumerate(initial) if v>0]
    started=time.perf_counter()
    report=dict(method="one exact RREF; original support order; first nonzero row pivot",
        support_count=len(support),support_sha256=digest(support),
        free_variable_rule="retain original exactly normalized binary64 dual values",
        support_changed_or_retried=False,certified=False)
    if len(support)>limits["max_support"] or width+1>limits["max_equations"]:
        return dict(report,status="unresolved_resource_extent"),None
    pivots=[]
    try:
        def guard(values=()):
            if time.perf_counter()-started>limits["wall_seconds"]:
                raise ReconstructionLimit("wall_seconds")
            for v in values:
                if max(abs(v.numerator).bit_length(),v.denominator.bit_length())>limits["max_fraction_bits"]:
                    raise ReconstructionLimit("fraction_bits")
        matrix=[[G[i][j] for i in support]+[F(0)] for j in range(width)]
        matrix.append([F(1)]*len(support)+[F(1)])
        for row in matrix:guard(row)
        rank=0
        for column in range(len(support)):
            guard()
            selected=next((r for r in range(rank,len(matrix)) if matrix[r][column]!=0),None)
            if selected is None:continue
            matrix[rank],matrix[selected]=matrix[selected],matrix[rank]
            pivot=matrix[rank][column]
            matrix[rank]=[v/pivot for v in matrix[rank]]
            guard(matrix[rank])
            for r in range(len(matrix)):
                if r==rank or matrix[r][column]==0:continue
                factor=matrix[r][column]
                matrix[r]=[a-factor*b for a,b in zip(matrix[r],matrix[rank],strict=True)]
                guard(matrix[r])
            pivots.append(column);rank+=1
            if rank==len(matrix):break
        for row in matrix:
            if all(v==0 for v in row[:-1]) and row[-1]!=0:
                return dict(report,status="unresolved_inconsistent_exact_support",rank=rank,
                    elapsed_seconds=time.perf_counter()-started),None
        pivot_set=set(pivots)
        free=[j for j in range(len(support)) if j not in pivot_set]
        solution=[initial[i] for i in support]
        for r,column in enumerate(pivots):
            solution[column]=matrix[r][-1]-sum((matrix[r][j]*solution[j] for j in free),F(0))
            guard((solution[column],))
        weights=[F(0)]*len(G)
        for i,value in zip(support,solution,strict=True):weights[i]=value
        verification=verify_lambda(G,weights,width)
        good=verification["unbounded_nonseparability_proved"]
        return dict(report,status="certified" if good else "unresolved_exact_solution_not_nonnegative",
            certified=good,rank=rank,free_variable_count=len(free),
            pivot_columns=pivots,verification=verification,
            elapsed_seconds=time.perf_counter()-started),weights
    except ReconstructionLimit as error:
        return dict(report,status="unresolved_resource_limit",reason=str(error),
            pivot_steps_completed=len(pivots),elapsed_seconds=time.perf_counter()-started),None

