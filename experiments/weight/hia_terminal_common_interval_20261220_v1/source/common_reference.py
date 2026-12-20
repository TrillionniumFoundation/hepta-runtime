"""Unbounded-integer specification; no native calls, compilation or models.

The F32 reference uses exponent/bit-length rounding, not native rank bisection.
Only an explicitly invoked future functional test may evaluate this module.
"""
from common_layout import *

def f64_numerator(word):
    if type(word) is not int or not 0<=word<(1<<64):
        raise ValueError('f64 word')
    exponent=(word>>52)&2047
    if exponent==2047:
        raise ValueError('nonfinite')
    fraction=word&((1<<52)-1)
    magnitude=fraction if exponent==0 else ((1<<52)|fraction)<<(exponent-1)
    return -magnitude if word>>63 else magnitude

def f32_numerator(word):
    if type(word) is not int or not 0<=word<(1<<32):
        raise ValueError('f32 word')
    exponent=(word>>23)&255
    if exponent==255:
        raise ValueError('nonfinite F32')
    fraction=word&((1<<23)-1)
    magnitude=fraction if exponent==0 else ((1<<23)|fraction)<<(exponent-1)
    return (-magnitude if word>>31 else magnitude)<<925

def positive_floor_word(value):
    if value<0:
        raise ValueError('nonnegative integer required')
    maximum=f32_numerator(F32_MAX_MAG_WORD)
    if value>=maximum:
        return F32_MAX_MAG_WORD
    if value<(1<<948):
        return value>>925
    shift=value.bit_length()-24
    significand=value>>shift
    exponent=shift-925+1
    return (exponent<<23)|(significand-(1<<23))

def ceil_rank(value):
    maximum=f32_numerator(F32_MAX_MAG_WORD)
    if value>maximum:
        return F32_VALUE_COUNT
    if value<=-maximum:
        return 0
    if value<0:
        return F32_MAX_MAG_WORD-positive_floor_word(-value)
    word=positive_floor_word(value)
    return F32_MAX_MAG_WORD+word+(f32_numerator(word)!=value)

def rank_value(rank):
    if not 0<=rank<F32_VALUE_COUNT:
        raise ValueError('finite rank')
    if rank<F32_MAX_MAG_WORD:
        return f32_numerator(0x80000000|(F32_MAX_MAG_WORD-rank))
    return f32_numerator(rank-F32_MAX_MAG_WORD)

def f32_interval(lower,lower_open,upper,upper_open):
    lo=0 if lower is None else ceil_rank(lower)
    if lower is not None and lower_open and lo<F32_VALUE_COUNT and rank_value(lo)==lower:
        lo+=1
    # Greatest <= U is obtained from the exact ceil of -U by sign symmetry.
    upper_exclusive=F32_VALUE_COUNT if upper is None else F32_VALUE_COUNT-ceil_rank(-upper)
    if upper is not None and upper_open and upper_exclusive>0 and rank_value(upper_exclusive-1)==upper:
        upper_exclusive-=1
    return {'lower_rank':lo,'upper_exclusive_rank':upper_exclusive,
        'nonempty':lo<upper_exclusive}

def compile_reference(rows,nonnegative=False):
    if len(rows)>MAX_STATES:
        raise ValueError('state budget')
    L=0 if nonnegative else None;U=None;Lopen=Uopen=False
    Lsrc={'kind':2,'row':NO_SOURCE,'target':NO_SOURCE,'competitor':NO_SOURCE,'state_id':0} if nonnegative else None
    Usrc=None;first=None;failure_map=[];count=independent=invalid=0
    for i,row in enumerate(rows):
        y=row['target'];mask=row['legal_mask'];ranks=row['tie_ranks']
        if type(y) is not int or not 0<=y<6 or type(mask) is not int or not 0<=mask<64:
            raise ValueError('row metadata')
        if sorted(ranks)!=list(range(6)):
            raise ValueError('rank permutation')
        q=[f64_numerator(w) for w in row['score_words']]
        margin=[f64_numerator(w) for w in row['margin_words']]
        if len(q)!=6 or len(margin)!=6 or any(m<0 for m in margin):
            raise ValueError('score or margin shape')
        if q[0]!=0 or q[4]!=-q[5] or abs(q[5])>(1<<1074):
            raise ValueError('frozen terminal formula')
        if any(margin[j]!=0 for j in range(6) if j==y or not(mask>>j)&1):
            raise ValueError('unused margins must be numerical zero')
        failed=0
        if not(mask>>y)&1:
            invalid+=1;failed=64
            if first is None:
                first={'kind':2,'row':i,'target':y,'competitor':NO_SOURCE,'state_id':row['state_id']}
            failure_map.append(failed);continue
        for j in range(6):
            if j==y or not(mask>>j)&1:
                continue
            count+=1
            d=q[y]-q[j]-margin[j]
            strict=margin[j]==0 and ranks[j]<ranks[y]
            coefficient=int(j>=4)-int(y>=4)
            src={'kind':1,'row':i,'target':y,'competitor':j,'state_id':row['state_id']}
            if coefficient==0:
                if d<0 or (d==0 and strict):
                    failed|=1<<j;independent+=1
                    if first is None:first=src
            elif coefficient==1:
                bound=-d
                if L is None or bound>L or (bound==L and strict and not Lopen):
                    L,Lopen,Lsrc=bound,strict,src
            else:
                bound=d
                if U is None or bound<U or (bound==U and strict and not Uopen):
                    U,Uopen,Usrc=bound,strict,src
        failure_map.append(failed)
    empty=L is not None and U is not None and (L>U or (L==U and (Lopen or Uopen)))
    return {'lower':L,'upper':U,'lower_open':Lopen,'upper_open':Uopen,
        'lower_source':Lsrc,'upper_source':Usrc,'first_failure':first,
        'comparisons':count,'independent_failures':independent,'invalid_targets':invalid,
        'failure_map':failure_map,'interval_empty':empty,
        'real_contract_feasible':not(empty or independent or invalid),
        'f32_interval':f32_interval(L,Lopen,U,Uopen),'new_model_or_NDU':0}
