"""Compile and exercise HIA against an independent clipped-score dual."""
from core import HERE,sha,pack,require,check,native,compile_hia
from emit import BASE,BAD,P,R,S,RADII
from collections import Counter
from pathlib import Path
import json,zlib,random,argparse,time

SAMPLE='9acb6b0a51cc2aae271ffd77ab7810033af08a70a346c11a2f2c81f338279cf5'


def sample():
    p=HERE/'sample.z'
    raw=zlib.decompress(p.read_bytes()) if p.exists() else (HERE/'panel.json').read_bytes().rstrip()
    require(sha(raw)==SAMPLE,'sample digest')
    data=json.loads(raw)
    require(len(data)==64,'sample completeness')
    return data


def dual(old,new,active):
    # Maximize the clipped lower expression instead of moving probability in score order.
    min_gain=[10**50]*3
    for knot in set(r for r,n,p in old+new):
        g=[0,0,0]
        for sign,atoms in ((-1,old),(1,new)):
            v=[(sign*(r-n*(R//100)-5*max(0,knot-r)),m) for r,n,m in atoms]
            floor=min(w for w,m in v)
            caps=[(cap-floor,sum(min(x,cap)*m for x,m in v)) for cap in set(z for z,m in v)]
            for k,t in enumerate(RADII):
                g[k]+=max(avg-t*z for z,avg in caps)
        min_gain=list(map(min,min_gain,g))
    count=len(old)+len(new)
    error=6*P+25*(R//4)*count
    ppm=[[v-error,v+error] for v in min_gain]
    mask=0
    for i,(lo,hi) in enumerate(ppm):
        if lo>0:
            mask|=active<<i
        elif hi>0:
            mask|=8<<i
    return dict(gain=min_gain,mask=mask,bounds=ppm,knots=count)


def synthetic():
    rare=[[0,1,P-1],[2*R,7,1]]
    flat=[[0,1,P]]
    extremes=[[-2*R,7,P//7],[2*R,1,P-P//7]]
    same=[[-2*R,7,P//2],[-2*R,1,P//2]]
    zero=[[-2*R,7,0],[0,2,P]]
    wide=[[-2*R+(j*4*R)//53,j%7+1,P//54+int(j<P%54)] for j in range(54)]
    data=[flat,rare,extremes,same,zero,wide]
    for x in data:
        for y in data:
            yield [0,1,x,y]
    rng=random.Random(8924112)
    def row():
        points=[0]+sorted(rng.randint(0,P) for _ in range(rng.randrange(12)))+[P]
        return [[rng.randint(-2*R,2*R),rng.randrange(1,8),b-a] for a,b in zip(points,points[1:])]
    for j in range(256):
        yield [j,int(j%7!=0),row(),row()]


def guards(f):
    state=BASE+P
    end=54*BASE+P
    failures=[
      ('feed',(0,1,0,1,P)),('feed',(0,0,-2*R-1,1,P)),('feed',(0,0,2*R+1,1,P)),
      ('feed',(0,0,0,8,0)),('feed',(0,0,0,0,P)),('feed',(0,0,0,1,-1)),
      ('feed',(end,54,0,1,0)),('feed',(state,1,0,1,1)),('feed',(0,0,0,1,P+1)),
      ('cover',(1,1,state-1,state)),('cover',(1,2,state,state)),('cover',(0,1,P,state)),
      ('cover',(55,54,55*BASE+P,end)),('knot',(1,1,0,1,0,0)),('knot',(1,1,1,0,1,0)),
      ('knot',(1,1,0,0,0,-2*R-1)),('score',(2,0,1,0)),('score',(1,0,8,0)),
      ('score',(1,0,1,2*R+1)),('move',(0,0,P,1,0,-1,0)),('move',(0,0,P,0,1,1,0)),
      ('move',(0,0,P,0,0,0,P//50)),('move',(1,0,P,0,0,0,0)),
      ('move',(0,P,1,0,0,0,0)),('move',(0,0,P,23*R,23*R,-23*R,0)),
      ('finish',(1,0,P,0,1,1,1)),('finish',(0,0,P-1,0,0,1,1)),('finish',(1,0,P,0,0,1,2)),
      ('finish',(1,25*S,P,23*R,23*R,1,1)),('finish',(0,25*S,P,23*R,23*R,1,1)),
      ('merge',(0,23*S+1,0)),('merge',(0,0,-23*S-1)),('merge',(BAD,0,0)),
      ('bound',(1,1,0,0)),('bound',(1,1,BAD,1)),('verdict',(1,1,2,1,0,0,0,1)),
      ('verdict',(1,1,1,1,0,0,0,1)),('verdict',(1,1,2,2,0,1,0,1)),
      ('verdict',(1,1,2,2,0,0,1,1)),('verdict',(1,1,2,2,0,0,0,2))]
    for key,args in failures:
        require(getattr(f,key)(*args)==BAD,key)
    requests=0
    for d in ([],[[0,1,P]]*2,[[0,1,P-1]],[[0,1,P],[0,1,-1]],[[0,1,1<<65]],
              [[True,1,P]],[[0,1]],[[0,1,P]]+[[0,1,0]]*54):
        try:
            check(f,d,[[0,1,P]],1)
        except ValueError:
            requests+=1
        else:
            raise ValueError('malformed distribution')
    count=0
    for a in range(1,55):
        for b in (1,2,54):
            e=6*P+(a+b)*(25*R//4)
            for active in (0,1):
                for z in (-25*S,-e-1,-e,-e+1,0,e-1,e,e+1,25*S):
                    expect=7*active if z>e else 56 if z>-e else 0
                    require(f.verdict(a,b,a+b,a+b,z,z,z,active)==expect,'strict zero')
                    require(f.bound(a,b,z,-1)==z-e and f.bound(a,b,z,1)==z+e,'error')
                    count+=1
    return dict(bad_inputs=len(failures),bad_records=requests,edges=count)


def run(ops,values):
    rows=list(values)
    counters=Counter()
    start=time.perf_counter_ns()
    results=[check(ops,a,b,ok) for i,ok,a,b in rows]
    elapsed=time.perf_counter_ns()-start
    for out,(i,ok,a,b) in zip(results,rows,strict=True):
        require(out==dual(a,b,ok),'integer dual')
        counters.update(dict(knots=out['knots'],prefixes=1,eligible=ok))
        for j,key in enumerate(('nominal','tv01','tv05')):
            counters[key]+=out['mask']>>j&1
            counters[key+'_unclear']+=out['mask']>>(3+j)&1
    return dict(items=sha(pack(rows)),outputs=sha(pack(results)),counts=dict(counters),ns=elapsed)


def exercise(ops):
    return dict(faults=guards(ops),synthetic=run(ops,synthetic()),public=run(ops,sample()))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('output',type=Path)
    args=p.parse_args()
    require(not args.output.exists() and not (HERE/'tv.so').exists(),'use a fresh output location')
    image=compile_hia(HERE)
    print(image,flush=True)
    result=exercise(native(HERE,image))
    result.update(image=image,sample=SAMPLE,
             sources={k:sha((HERE/k).read_bytes()) for k in ('emit.py','transport.hia','core.py','bench.py')})
    content=pack(result)+b'\n'
    with args.output.open('xb') as f:
        f.write(content)
    print(sha(content),len((HERE/'tv.so').read_bytes()),result)
