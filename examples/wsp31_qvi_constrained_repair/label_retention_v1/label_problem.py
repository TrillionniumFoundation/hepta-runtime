"""Closed exact-affine label domain; no optimization or model execution."""
from fractions import Fraction as F
import math
import numpy as np
from scipy.sparse import csc_matrix, hstack, vstack
from repair_problem import comparison_rows, encode_candidate, upward, TAU, RADIUS, HEAD_START, TOTAL_BYTES
from certificates_v2 import exact_rows, dot, rational


def downward(q):
    q=rational(q);value=float(q)
    if rational(value)>q:value=float(np.nextafter(value,-math.inf))
    if not math.isfinite(value):raise ValueError('Nonfinite rounded RHS')
    return value


def assemble(protected_features,protected_labels,target_feature,target_label,parent_head):
    theta=np.asarray(parent_head,dtype=np.float64).ravel()
    if theta.shape!=(90,) or not np.isfinite(theta).all():raise ValueError('Physical head shape/finite')
    cr,rids=comparison_rows(protected_features,protected_labels)
    ae,eids=comparison_rows(np.asarray(target_feature).reshape(1,8),[target_label])
    qt=list(map(rational,theta))
    protected_margin=[dot(row,qt) for row in exact_rows(cr)]
    target_margin=[dot(row,qt) for row in exact_rows(ae)]
    labels=np.asarray(protected_labels)
    for m,(r,j) in zip(protected_margin,rids):
        if m<0 or (j<int(labels[r]) and m==0):
            raise ValueError('Retained parent fails exact first-argmax qualification')
    retained_lower=[-m for m in protected_margin]
    lp_lower=retained_lower+[-m for m in target_margin]
    qp_lower=retained_lower+[TAU-m for m in target_margin]
    lp_matrix=vstack([hstack([cr,csc_matrix((cr.shape[0],1))]),
                      hstack([ae,csc_matrix(-np.ones((9,1)))])],format='csc')
    qp_matrix=vstack([cr,ae],format='csc')
    return dict(protection=cr,target=ae,protection_margin=protected_margin,
        protection_original_lower=retained_lower,target_margin=target_margin,
        protection_row_ids=rids,target_row_ids=eids,
        exact_lp_lower=lp_lower,exact_qp_lower=qp_lower,
        lp=dict(c=np.r_[np.zeros(90),-1.],matrix=lp_matrix,
            row_lower=np.asarray([downward(q) for q in lp_lower]),
            col_lower=np.r_[-np.ones(90),-np.inf],col_upper=np.r_[np.ones(90),np.inf]),
        qp=dict(c=np.zeros(90),matrix=qp_matrix,
            row_lower=np.asarray([upward(q) for q in qp_lower]),
            col_lower=-np.ones(90),col_upper=np.ones(90),identity_hessian=True))


def exact_firstmax_retained(problem,actual_delta,protected_labels):
    margins=[m+dot(row,actual_delta) for m,row in
             zip(problem['protection_margin'],exact_rows(problem['protection']))]
    violations=0;strict_ties=0
    for m,(r,j) in zip(margins,problem['protection_row_ids']):
        smaller=j<int(protected_labels[r])
        violations+=int(m<0 or (smaller and m==0))
        strict_ties+=int(smaller and m==0)
    return dict(passed=violations==0,violations=violations,
                lower_index_zero_ties=strict_ties,exact_first_max_rule=True)
