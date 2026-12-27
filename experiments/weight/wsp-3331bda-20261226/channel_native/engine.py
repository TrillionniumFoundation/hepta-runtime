"""Schedule a seven-class readout using scalar HIA functions and host-owned arrays."""
from common import (D,N,C,L,R,Q,H,S,G,V,BAD,UNIT,F32,HERE,MIN_GAIN,
                    BUDGET,PARENT,BASE_WORDS,file_of,words,sha,encode)
from collections import Counter
import struct
I=range(C)


def checked(z):
    if z==BAD:
        raise ArithmeticError('invalid fixed-point domain')
    return z


def require(flag,message):
    if not flag:
        raise ValueError(message)


def col(matrix,j):
    return [row[j] for row in matrix]


def zero():
    return [[0]*C for _ in I]


def rows(f):
    return [[f(i,j) for j in I] for i in I]


def validate(ops,examples,size):
    require(len(examples)==size,'sample count')
    for point,y in examples:
        require(len(point)==C and all(type(x) is int and -2**63<=x<2**63 for x in [*point,y]),'integers')
        require(ops.row(y,*point)==1,'invalid row')


def moments(ops,examples):
    validate(ops,examples,N)
    px=[0]*C;py=[0]*C
    xx=zero();xy=zero()
    for point,label in examples:
        hot=[ops.hot(label,j) for j in I]
        for i in I:
            px[i]=ops.add(px[i],point[i])
            py[i]=ops.add(py[i],hot[i])
            for j in I:
                xx[i][j]=ops.mac(xx[i][j],point[i],point[j])
                xy[i][j]=ops.mac(xy[i][j],point[i],hot[j])
    count=[checked(ops.prior(v)) for v in py]
    require(ops.seven(*count)==39 and ops.seven(*px)==L,'sum')
    A=rows(lambda i,j:ops.moment(xx[i][j],px[i],px[j],int(i==j)))
    B=rows(lambda i,j:ops.moment(xy[i][j],px[i],py[j],0))
    return px,count,A,B


def split(ops,M):
    high=rows(lambda i,j:checked(ops.round(M[i][j])))
    low=rows(lambda i,j:checked(ops.low(M[i][j],high[i][j])))
    return high,low


def eliminate(ops,U,V):
    # Triangular factorization and seven right-hand sides share each pivot.
    a=[r+s for r,s in zip(U,V,strict=True)]
    for k in I:
        for i in range(k+1,C):
            for j in range(k+1,2*C):
                a[i][j]=checked(ops.elim(a[i][j],a[i][k],a[k][j],a[k][k]))
    x=zero()
    for i in reversed(I):
        for j in I:
            x[i][j]=checked(ops.back(a[i][i],a[i][j+C],*a[i][:C],*col(x,j)))
    return x,[a[i][i] for i in I]


def residual(ops,U,u,V,v,x):
    maximum=0
    norms=[]
    for j in I:
        vector=col(x,j)
        require(all(-3*Q<=a<=3*Q for a in vector),'matrix bound')
        column=[]
        for i in I:
            top=ops.residual(V[i][j],*U[i],*vector)
            bottom=ops.residual(v[i][j],*u[i],*vector)
            column.append(checked(ops.bound(top,bottom)))
        norm=ops.seven(*column)
        norms.append(norm)
        maximum=ops.hi(maximum,norm)
    return checked(ops.cover(maximum)),norms


def direct(ops,M,px):
    centered=rows(lambda i,j:checked(ops.center(M[i][j],ops.seven(*M[i]))))
    projected=rows(lambda i,j:ops.project(centered[i][j],ops.seven(*col(centered,j))))
    for i in I:
        require(ops.seven(*projected[i])==ops.seven(*col(projected,i))==0,'double centering')
    # (e_i-mu)^T already annihilates the vector of ones. Cancel the redundant
    # left projection before weighting by px to reduce the product bit width.
    direction=rows(lambda i,j:checked(ops.direction(centered[i][j],*px,*col(centered,j))))
    return projected,direction


def scales(ops,d,err,count):
    result=[]
    for mode in range(3):
        cap=S
        for i in I:
            for j in I:
                cap=ops.lo(cap,checked(ops.scale(d[i][j],err,count[j],mode)))
        result.append(cap)
    lo,hi,applied=result
    require(0<=applied<=lo<=hi<=S,'scale order')
    return result


def channel(ops,d,err,count,s):
    lo,hi,applied=s
    q=[];bound=[]
    for row in d:
        raw=[checked(ops.numerator(count[j],applied,row[j])) for j in I]
        base=[ops.quot(v) for v in raw]
        rest=[ops.rest(v) for v in raw]
        left=checked(ops.deficit(*base))
        output=[checked(ops.allocate(j,rest[j],left,base[j],count[j],*rest)) for j in I]
        require(ops.seven(*output)==G,'mass')
        q.append(output)
        bound.append([checked(ops.error(v,err,applied,hi)) for v in row])
    cap=0
    for row in bound:
        for z in row:
            cap=ops.hi(cap,z)
    return q,bound,cap


def fit(ops,examples):
    px,count,A,B=moments(ops,examples)
    U,u=split(ops,A);W,w=split(ops,B)
    M,pivots=eliminate(ops,U,W)
    err,norms=residual(ops,U,u,W,w,M)
    projected,d=direct(ops,M,px)
    s=scales(ops,d,err,count)
    q,bound,cap=channel(ops,d,err,count,s)
    return dict(px=px,count=count,M=M,pivots=pivots,err=err,norms=norms,s=s,
                projected=projected,d=d,q=q,bound=bound,limit=cap,
                moments=sha(encode([A,B])),examples=sha(encode(examples)))


def loss(ops,points,q,prior):
    validate(ops,points,V)
    base=[[G*int(i==j) for j in I] for i in I]
    sums=[0,0,0]
    for p,y in points:
        for j in I:
            scores=[ops.predict(*p,*col(base,j)),ops.prob(prior[j]),ops.predict(*p,*col(q,j))]
            for i,v in enumerate(scores):
                sums[i]=ops.add(sums[i],ops.loss(y,j,v))
    return sums


def flatten(q):
    return [v for row in q for v in row]


def packet(ops,source,q):
    before=words(source)
    changes=[]
    after=[]
    for i,v in enumerate(flatten(q)):
        w=checked(ops.word(i,v,before[i],before[i],0))
        changes.append(dict(index=i,expected_hex=struct.pack('<I',before[i]).hex(),
                            replacement_hex=struct.pack('<I',w).hex()))
        after.append(w)
    return file_of(after),changes


def reverse(ops,source,q,candidate):
    before=words(source);current=words(candidate)
    restored=[]
    for i,v in enumerate(flatten(q)):
        restored.append(checked(ops.word(i,v,before[i],current[i],1)))
    return file_of(restored)


def judge(ops,plan,validation,source,readback,budget):
    permit=ops.permit(49,budget,int(source==PARENT),int(plan['limit']<=Q//512))
    actual=words(readback)
    expected=flatten(plan['q'])
    mismatch=0
    loaded=[]
    for i,v in enumerate(expected):
        mismatch=ops.add(mismatch,int(ops.word(i,v,BASE_WORDS[i],actual[i],1)==BAD))
        f=struct.unpack('<f',struct.pack('<I',actual[i]))[0]
        require(0<f<1 and (f*G).is_integer(),'non-grid probability')
        z=int(f*G)
        # Validate the reconstructed grid value against the actual stored bit pattern.
        checked(ops.word(i,z,BASE_WORDS[i],actual[i],1))
        loaded.append(z)
    q=[loaded[i:i+7] for i in range(0,49,7)]
    require(all(ops.seven(*r)==G for r in q),'readback mass')
    scores=loss(ops,validation,q,plan['count'])
    decision=ops.decision(permit,len(validation),*scores,mismatch,plan['limit'])
    return dict(scores=scores,mismatch=mismatch,decision=decision,permit=permit)


def perturb(q):
    # Preserve total mass. An exact word comparison must catch a two-ULP-grid substitution.
    altered=[row.copy() for row in q]
    altered[0][0]+=1
    altered[0][1]-=1
    return altered
