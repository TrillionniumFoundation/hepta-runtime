"""Physical 90-word QVI LP/QP assembly; constructing a problem does not solve it."""
from fractions import Fraction as F
import math
import struct
import numpy as np
from scipy.sparse import csc_matrix, csr_matrix, hstack, vstack
from certificates import exact_rows, dot, rational, serialized_delta

TAU=F(1,2**20)
RADIUS=F(1)
HEAD_START=806
TOTAL_BYTES=1526


def upward(q):
    q=rational(q); f=float(q)
    if rational(f)<q: f=float(np.nextafter(f,math.inf))
    return f


def comparison_rows(features, labels):
    features=np.asarray(features,dtype=np.float64); labels=np.asarray(labels)
    if features.ndim!=2 or features.shape[1]!=8 or len(features)!=len(labels):
        raise ValueError('Expected eight features and one label per row')
    if not np.isfinite(features).all() or not np.isin(labels,np.arange(10)).all():
        raise ValueError('Invalid feature/label')
    rr=[];cc=[];vv=[]; classes=[]
    for i,(feature,label) in enumerate(zip(features,labels)):
        x=np.r_[feature,1.]; y=int(label)
        for k in range(10):
            if k==y: continue
            row=len(classes); classes.append((i,k))
            for j,value in enumerate(x):
                if value:
                    rr.extend((row,row)); cc.extend((j*10+y,j*10+k)); vv.extend((value,-value))
    return csr_matrix((vv,(rr,cc)),shape=(len(classes),90)),classes


def assemble(protected_features, protected_labels, target_feature, target_label, parent_head):
    theta=np.asarray(parent_head,dtype=np.float64).ravel()
    if theta.shape!=(90,) or not np.isfinite(theta).all(): raise ValueError('Head shape/finite')
    cr,row_ids=comparison_rows(protected_features,protected_labels)
    ae,target_ids=comparison_rows(np.asarray(target_feature).reshape(1,8),[target_label])
    exact_theta=list(map(rational,theta))
    margin=[dot(row,exact_theta) for row in exact_rows(ae)]
    lp_a=vstack([hstack([cr,csc_matrix((cr.shape[0],1))]),
                 hstack([ae,csc_matrix(-np.ones((9,1)))])],format='csc')
    qp_a=vstack([cr,ae],format='csc')
    return dict(protection=cr,target=ae,target_margin=margin,protection_row_ids=row_ids,
                target_row_ids=target_ids,
                lp=dict(c=np.r_[np.zeros(90),-1.],matrix=lp_a,
                        row_lower=np.r_[np.zeros(cr.shape[0]),[upward(-m) for m in margin]],
                        col_lower=np.r_[-np.ones(90),-np.inf],col_upper=np.r_[np.ones(90),np.inf]),
                qp=dict(c=np.zeros(90),matrix=qp_a,
                        row_lower=np.r_[np.zeros(cr.shape[0]),[upward(TAU-m) for m in margin]],
                        col_lower=-np.ones(90),col_upper=np.ones(90),identity_hessian=True),
                exact_qp_lower=[F(0)]*cr.shape[0]+[TAU-m for m in margin])


def encode_candidate(parent_bytes, solver_delta):
    if len(parent_bytes)!=TOTAL_BYTES: raise ValueError('Expected the bound QVI export size')
    old=np.asarray(struct.unpack('<90d',parent_bytes[HEAD_START:]),dtype=np.float64)
    d=np.asarray(solver_delta,dtype=np.float64)
    if d.shape!=(90,) or not (np.isfinite(old).all() and np.isfinite(d).all()):
        raise ValueError('Invalid physical update')
    new=old.copy(); active=d!=0.; new[active]=old[active]+d[active]
    if not np.isfinite(new).all(): raise ValueError('Overflow while encoding')
    encoded=parent_bytes[:HEAD_START]+struct.pack('<90d',*new)
    reloaded=np.asarray(struct.unpack('<90d',encoded[HEAD_START:]),dtype=np.float64)
    actual=serialized_delta(old,reloaded)
    return encoded,actual
