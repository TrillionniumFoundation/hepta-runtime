"""Prepare-only frozen-representation PRICE proposals; no file I/O at import.

NumPy points require original Torch F32 storage, replay and complete norm gates.
No function in this module authorizes or runs an encoder or production edit.
"""
from fractions import Fraction
import math
import struct

ARM_CHECKPOINTS = (1, 10, 64, 1000)
CONSTRUCTION_INSET = Fraction(1023, 1024)
RIDGE_LAMBDA = 1e-3


def require_release(release):
    if release is not True:
        raise RuntimeError('PREPARE_ONLY_NO_FIT_RELEASE')


def fraction_json(x):
    x = Fraction(x)
    return {'numerator_hex': hex(x.numerator),
            'denominator_hex': hex(x.denominator), 'display_float': float(x)}


def f32_scaled_integers(raw):
    """Finite binary32 words exactly represented as integers times 2**-149."""
    if len(raw) % 4: raise ValueError('F32_WORD_LENGTH')
    out = []
    for (word,) in struct.iter_unpack('<I', raw):
        e = (word >> 23) & 255
        m = word & 0x7fffff
        if e == 255: raise ValueError('NONFINITE_F32_WORD')
        value = m if e == 0 else ((1 << 23) | m) << (e - 1)
        out.append(-value if word >> 31 else value)
    return out


def affine_ball(parent, latest, protection_H, radius, *, release=False):
    """Numerical SVD affine section. Never label this an exact nullspace proof."""
    require_release(release)
    import numpy as np
    parent=np.asarray(parent,dtype=np.float64).reshape(768)
    latest=np.asarray(latest,dtype=np.float64).reshape(768)
    delta=latest-parent
    if protection_H is None:
        center=np.zeros(768);Z=np.eye(768);rank=0;cutoff=0.;residual=0.
    else:
        C=np.asarray(protection_H,dtype=np.float64).reshape(280,768)
        norms=np.linalg.norm(C,axis=1)
        Cn=C/np.where(norms > 0,norms,1.0)[:,None]
        _,s,Vt=np.linalg.svd(Cn,full_matrices=True)
        cutoff=64*np.finfo(np.float64).eps*max(Cn.shape)*(s[0] if len(s) else 0.)
        rank=int(np.count_nonzero(s > cutoff))
        center=Vt[:rank].T@(Vt[:rank]@delta)
        Z=Vt[rank:].T
        residual=float(np.max(np.abs(C@(center-delta))))
    r2=radius*radius-float(center@center)
    if r2 < 0 or not np.isfinite(r2):
        raise ValueError('PROTECTION_SECTION_OUTSIDE_CONSTRUCTION_BALL')
    r=math.sqrt(r2)
    start=Z.T@(delta-center)
    norm=float(np.linalg.norm(start));start=start if norm <= r else start*(r/norm)
    return {'parent':parent,'center':center,'Z':Z,'radius':r,'start':start,
            'rank':rank,'rank_cutoff':cutoff,'affine_residual':residual,
            'construction_parent_radius':radius,
            'scope':'SVD numeric proposal; stored F32 original replay is authoritative'}


def ridge_problem(train_H, labels, section, *, release=False):
    require_release(release)
    import numpy as np
    H=np.asarray(train_H,dtype=np.float64)
    if H.shape != (32,7,768) or len(labels) != 32:
        raise ValueError('EXACT_32_TRAIN_ROWS')
    y=np.asarray(labels,dtype=np.int64)
    if not ((y>=0)&(y<7)).all(): raise ValueError('TRAIN_LABEL_DOMAIN')
    X=(H-H.mean(axis=1,keepdims=True)).reshape(224,768)
    target=np.eye(7)[y]-1./7.
    scale=math.sqrt(float(np.sum(X*X))/224.)
    if scale == 0: scale=1.
    Z=section['Z'];fixed=section['parent']+section['center']
    M=X@Z/scale;c=(X@fixed-target.reshape(224))/scale
    Hessian=M.T@M/224.+RIDGE_LAMBDA*np.eye(Z.shape[1])
    values,vectors=np.linalg.eigh(Hessian)
    if len(values) and (not np.isfinite(values).all() or values[0] <= 0):
        raise ValueError('NON_POSITIVE_RIDGE_HESSIAN')
    return {'H':H,'X':X,'labels':y,'target':target,'scale':scale,'M':M,'c':c,
            'Hessian':Hessian,'gradient':M.T@c/224.,
            'eigenvalues':values,'eigenvectors':vectors,'section':section}


def direct_constrained_ridge(problem, *, release=False, accounting=None):
    require_release(release)
    import numpy as np
    s=problem['section'];r=s['radius'];e=problem['eigenvalues'];V=problem['eigenvectors'];g=V.T@problem['gradient']
    counts={} if accounting is None else accounting
    counts.update(gradient_steps=0,target_network_backward=0,dual_bracket_steps=0,dual_bisection_steps=0)
    def value(mu): return -(V@(g/(e+mu)))
    if len(e)==0: return np.empty(0),counts
    u=value(0.)
    if float(np.linalg.norm(u)) <= r: return u,counts
    if r == 0: return np.zeros_like(u),counts
    low=0.;high=max(1.,float(np.linalg.norm(g))/r)
    while float(np.linalg.norm(value(high))) > r:
        counts['dual_bracket_steps']+=1
        if counts['dual_bracket_steps'] > 64: raise ValueError('DUAL_BRACKET_CAP')
        high*=2.
    for _ in range(128):
        mid=(low+high)/2.
        if float(np.linalg.norm(value(mid))) > r: low=mid
        else: high=mid
        counts['dual_bisection_steps']+=1
    return value(high),counts


def projected_gradient_checkpoints(problem, objective, *, release=False, accounting=None):
    require_release(release)
    import numpy as np
    if objective not in ('ridge','ce'): raise ValueError('OBJECTIVE')
    s=problem['section'];u=s['start'].copy();r=s['radius'];Z=s['Z'];N=32
    if objective=='ridge':
        L=float(problem['eigenvalues'][-1]) if len(u) else RIDGE_LAMBDA
    else:
        M=problem['X']@Z
        sigma=float(np.linalg.svd(M,compute_uv=False)[0]) if M.size else 0.
        L=.5*sigma*sigma/N+RIDGE_LAMBDA
    saved={};counts={} if accounting is None else accounting
    counts.update(gradient_steps=0,gradient_steps_started=0,target_network_backward=0,objective=objective,fixed_step=1./L)
    for step in range(1,max(ARM_CHECKPOINTS)+1):
        counts['gradient_steps_started']+=1
        if objective=='ridge': grad=problem['Hessian']@u+problem['gradient']
        else:
            w=s['parent']+s['center']+Z@u
            logits=(problem['X']@w).reshape(N,7)
            logits-=logits.max(axis=1,keepdims=True)
            probs=np.exp(logits);probs/=probs.sum(axis=1,keepdims=True)
            probs[np.arange(N),problem['labels']]-=1.
            grad=Z.T@(problem['X'].T@probs.reshape(-1)/N)+RIDGE_LAMBDA*u
        u=u-grad/L
        norm=float(np.linalg.norm(u))
        if norm > r: u*=r/norm
        if not np.isfinite(u).all(): raise ValueError('NONFINITE_PGD_POINT')
        counts['gradient_steps']+=1
        if step in ARM_CHECKPOINTS: saved[step]=u.copy()
    return saved,counts


def row_from_reduced(section,u):
    return section['parent']+section['center']+section['Z']@u


def norm_matched_random(problem,direct_u,seed, *, release=False):
    require_release(release)
    import numpy as np
    rng=np.random.Generator(np.random.PCG64(seed))
    d=rng.standard_normal(len(direct_u))
    norm=float(np.linalg.norm(d))
    if not len(d) or norm==0: return np.zeros_like(d)
    return d*(float(np.linalg.norm(direct_u))/norm)


def exact_budget(parent_words, latest_effective_words):
    """Independent exact-word radius, not a substitute for original norm_report.

    All arguments must be actual stored F32 FULL effective tensors, never real
    BA reconstructions, factors or cropped rows in a norm denominator.
    """
    names = {'scorer.1', 'scorer.3', 'act_head.2'}
    if set(parent_words) != names or set(latest_effective_words) != names:
        raise ValueError('FULL_THREE_LAYER_DOMAIN')
    norms, deltas = {}, {}
    lengths = {'scorer.1':768*768*4, 'scorer.3':768*4, 'act_head.2':2*256*4}
    for name in sorted(names):
        if len(parent_words[name]) != lengths[name] or len(latest_effective_words[name]) != lengths[name]:
            raise ValueError('UNCROPPED_FULL_EFFECTIVE_MATRIX_REQUIRED')
        p = f32_scaled_integers(parent_words[name])
        q = f32_scaled_integers(latest_effective_words[name])
        if len(p) != len(q) or not p: raise ValueError('EFFECTIVE_DOMAIN_LENGTH')
        norms[name] = Fraction(sum(x*x for x in p), 1 << 298)
        deltas[name] = Fraction(sum((a-b)**2 for a,b in zip(p,q)), 1 << 298)
        if norms[name] <= 0: raise ValueError('ZERO_PARENT_NORM')
    fixed = names - {'scorer.3'}
    if any(deltas[n] > norms[n]/40000 for n in fixed):
        raise ValueError('FIXED_LAYER_ALREADY_EXCEEDS_LIMIT')
    layer_r2 = norms['scorer.3']/40000
    global_r2 = sum(norms.values())/160000 - sum(deltas[n] for n in fixed)
    if global_r2 < 0: raise ValueError('NO_GLOBAL_REMAINING_BUDGET')
    nominal = min(layer_r2, global_r2)
    return {'parent_squared': norms, 'latest_delta_squared': deltas,
            'per_layer_radius_squared': layer_r2,
            'global_remaining_radius_squared': global_r2,
            'nominal_radius_squared': nominal,
            'construction_radius_squared': nominal*CONSTRUCTION_INSET**2,
            'exact_word_basis': True,
            'does_not_replace_original_Torch_norm_report': True}


def sqrt_upper(x, fractional_bits=128):
    x = Fraction(x)
    if x < 0: raise ValueError('NEGATIVE_SQUARE')
    n = x.numerator << (2*fractional_bits)
    q = math.isqrt(n // x.denominator)
    if q*q*x.denominator < n: q += 1
    return Fraction(q, 1 << fractional_bits)


def radius_float_down(r2):
    r2 = Fraction(r2)
    value = math.sqrt(float(r2))
    while Fraction.from_float(value)**2 > r2:
        value = math.nextafter(value, 0.0)
    return value


def ideal_margin_outer_bounds(hidden_words, parent_row_words, labels, radius_squared):
    """Exact parent margins plus upward sqrt; only the fixed ideal readout family.

    Historical480 inputs are prohibited until ALL candidate artifacts freeze.
    This does not bound every F32 unmerged realization or upstream edits.
    """
    parent = f32_scaled_integers(parent_row_words)
    if len(parent) != 768 or len(hidden_words) != len(labels)*7*768*4:
        raise ValueError('FIXED_PRICE_SHAPE')
    h = f32_scaled_integers(hidden_words)
    out=[]
    for i,y in enumerate(labels):
        if type(y) is not int or not 0 <= y < 7: raise ValueError('LABEL_DOMAIN')
        opts=[h[(i*7+k)*768:(i*7+k+1)*768] for k in range(7)]
        pairs=[]
        for k in range(7):
            if k == y: continue
            d=[a-b for a,b in zip(opts[y],opts[k])]
            margin=Fraction(sum(a*b for a,b in zip(parent,d)),1 << 298)
            norm2=Fraction(sum(a*a for a in d),1 << 298)
            upper=margin+sqrt_upper(Fraction(radius_squared)*norm2)
            pairs.append({'competitor':k,'parent_margin':fraction_json(margin),
                          'upper':fraction_json(upper),
                          'strictly_unreachable_pair':upper < 0,
                          'target_tie_loses_to_lower_index':upper == 0 and k < y})
        out.append({'row':i,'target':y,'pairs':pairs,
                    'ideal_classification_impossible':any(p['strictly_unreachable_pair'] or p['target_tie_loses_to_lower_index'] for p in pairs)})
    return out
