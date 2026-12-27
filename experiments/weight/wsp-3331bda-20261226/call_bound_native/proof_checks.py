"""Exercise integer envelopes before thresholding. No deployment entry point."""
from kernel import ROOT,engine,POINTER,C,I,D,sha,need,raw
from build import compile_c
from pathlib import Path
from tempfile import TemporaryDirectory
from math import comb,factorial,prod
from emit import B
import argparse,random,json
N=512


def unpack(out,j):
    n,e=out[7*j:7*j+2]
    need(0<=n<=5 and 0<=e<1200,'length')
    digits=out[7*j+2:7*j+7]
    need(all(0<=u<B for u in digits) and not any(digits[n:]),'digits')
    need(not n or digits[n-1]!=0,'leading zero')
    return sum(x<<(30*(i+e)) for i,x in enumerate(digits[:n]))


def pack(value,e):
    n=(value.bit_length()+29)//30
    v=[(value>>(30*i))%(1<<30) for i in range(5)]
    return (I*7)(n,e if n else 0,*v)


def truth(k,j,m):
    if j==21:
        hist=[(4*D>>t,w-(k[t-1] if t else 0)) for t,w in enumerate(k)]+[(0,N-k[-1])]
        a=sum(prod((4096*m+(x-m)*(1<<(12-i)))**w for x,w in hist) for i in range(13))
        return a,26000*(4096*m)**N
    if not k[j] or (k[j]>256 and m==D):
        return 0,1
    a=800<<j
    if k[j]<=256:
        f=factorial(k[j]-1)
        c=sum(comb(N,i)*m**i*(D-m)**(N-i) for i in range(k[j]))
        return a*f*c,(a-1)*f*D**N
    f=factorial(N-k[j])
    c=sum(comb(N,i)*m**i*(D-m)**(N-i) for i in range(k[j],N+1))
    return (a-1)*f*D**N,(a-1)*a*c*f


def run(g,lib):
    ar=lib.arith
    ar.argtypes=[C.POINTER(type(g.api)),C.c_int,C.c_int,POINTER,POINTER,POINTER]
    ar.restype=C.c_int
    sides=lib.sides
    sides.argtypes=[C.POINTER(type(g.api)),C.c_int,POINTER,C.c_int,I,POINTER]
    sides.restype=C.c_int
    rng=random.Random(475109398)
    cases=0
    api=C.byref(g.api)
    for r in range(2,6):
        limit=B**r
        pairs=[(limit-1,437,1,0),(limit-1,0,limit-1,0),(B,0,0,0),
               (limit-1,31,limit-1,30),(B-1,10,B-1,9),(0,0,0,0)]
        pairs.extend((rng.randrange(limit),rng.randrange(466),rng.randrange(limit),
                      rng.randrange(466)) for i in range(512))
        for a,u,b,v in pairs:
            x,y=a<<(30*u),b<<(30*v)
            for op,z in enumerate((x+y,x*y)):
                out=(I*14)()
                need(ar(api,r,op,pack(a,u),pack(b,v),out)==0,'operation')
                low,high=unpack(out,0),unpack(out,1)
                step=B**max(0,(z.bit_length()+29)//30-r)
                need(low==z//step*step and high==(z+step-1)//step*step,'outward rounding')
                cases+=1
    need(ar(api,5,1,pack(1,900),pack(1,900),(I*14)())==-3,'capacity')
    grids=json.loads((ROOT/'native.json').read_bytes())['facts']['proposal']
    from study import fixtures
    counts=fixtures()
    tested=0
    for i in range(128):
        j=21 if i%4==0 else rng.randrange(21)
        if i%3==0:
            row=rng.randrange(4)
            k=counts[row]
            m=max(1,grids[row][j]+rng.randrange(2))
        else:
            k=sorted(rng.randrange(513) for _ in range(21))
            max_m=D*(6 if j==21 else 1)
            m=(1,max_m,rng.randrange(1,max_m+1))[i//3%3]
        left,right=truth(k,j,m)
        for r in (3,4,5):
            out=(I*42)()
            need(sides(api,r,(I*21)(*k),j,m,out)==0,'envelope')
            for t,z in enumerate((left,right)):
                a=unpack(out,t)
                b=unpack(out,t+2)
                c=unpack(out,t+4)
                need(a<=z<=min(b,c),'side containment')
                need((z-a)*B**(r-1)<=2048*a,'relative envelope')
                tested+=1
    return dict(operations=cases,side_checks=tested,overflow_rejected=1,
                pins={f:sha((ROOT/f).read_bytes()) for f in
                      ['inspect.c','proof_checks.py','traverse.c','fast.c','native.json']},
                program=g.meta['program'])


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--lib',type=Path,default=ROOT)
    p.add_argument('--translated',action='store_true')
    p.add_argument('--out',type=Path)
    args=p.parse_args()
    with TemporaryDirectory(dir=ROOT) as tmp,engine(args.lib,args.translated) as g:
        code=Path(tmp)/'test.so'
        compile_c(ROOT/'inspect.c',code,'-fsanitize=undefined','-fno-sanitize-recover=undefined')
        result=run(g,C.CDLL(str(code)))
    print(json.dumps(result,sort_keys=True))
    if args.out:
        with args.out.open('x') as fp:
            fp.write(json.dumps(result,sort_keys=True,indent=2)+'\n')
