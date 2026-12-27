"""Schedule synthetic 7-way plans and compare both HIA stages to exact fractions."""
from fractions import Fraction as F
from collections import defaultdict,Counter
import json
import math
import random
from pathlib import Path
import struct
import sys
import tempfile
import guard
import probe

HERE=Path(__file__).resolve().parent
sys.path.append(str(HERE.parent/'channel_native'))
import common
import adapter
import oracle
import stress
import memory

I=range(7)
SEED=840619

def fp(x,k):
    return struct.pack('<7'+k,*x)

def quantize(x):
    return list(struct.unpack('<7f',fp(x,'f')))

def examples():
    for name in common.SCENES:
        yield name,common.dataset(name)
    for name in stress.FAMILIES:
        d=stress.examples(name,SEED)
        yield 'fp32_'+name,[(quantize([v/sum(row) for v in row]),y) for row,y in d]
    yield 'symmetric',[([3,1,0,0,0,0,0] if i%2==0 else [1,3,0,0,0,0,0],i%2) for i in range(32)]
    yield 'tied',[([1]*7,i%2) for i in range(32)]

def boundary(t):
    # Endpoints are vertices of the simplex. Find one exact upper-envelope crossing.
    for i in I:
        for k in range(i+1,7):
            for a in I:
                for b in range(a+1,7):
                    x=t[i][a]-t[i][b]
                    y=t[k][a]-t[k][b]
                    if x*y>=0:
                        continue
                    w=x/(x-y)
                    s=[(1-w)*t[i][j]+w*t[k][j] for j in I]
                    if max(s)==s[b]:
                        return i,k,w
    return None

def cases(t):
    rng=random.Random(SEED)
    for i in range(64):
        x=[rng.random()**3 for _ in I]
        for k in ('f','d'):
            yield 'ordinary_'+k,fp(x,k)
    for k,m,tiny in [('f',float.fromhex('0x1.fffffep127'),2.**-149),
                     ('d',float.fromhex('0x1.fffffffffffffp1023'),2.**-1074)]:
        for row in ([m]*7,[tiny]*7,[tiny,m,tiny,0,1,tiny,m],[0]*6+[m],[1,1,1,1,1,1,2]):
            yield 'extreme_'+k,fp(row,k)
    edge=boundary(t)
    if edge:
        i,k,w=edge
        row=[0]*7
        row[i],row[k]=1-w,w
        yield 'rational_boundary',row.copy()
        for code in ('f','d'):
            for sign in (-1,1):
                for bits in (8,12,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,30,40,50,52,53,54):
                    v=w+F(sign,2**bits)
                    if 0<v<1:
                        row[i],row[k]=1-v,v
                        yield 'edge_'+code,fp(row,code)
            # The next representable upper and lower FP word, changing one entry.
            fmt='<'+code
            ii='<'+('I' if code=='f' else 'Q')
            bit=struct.unpack(ii,struct.pack(fmt,float(w)))[0]
            for step in (-1,0,1):
                if bit+step>=0:
                    row[i]=1-w
                    row[k]=struct.unpack(fmt,struct.pack(ii,bit+step))[0]
                    yield 'edge_'+code,fp(row,code)

def naive(plan,row):
    points,den=guard.ratios(row)
    n,_=guard.encode(points,den,guard.D)
    d=[(sum(n[i]*plan['q'][i][j] for i in I)+guard.D//2)//guard.D for j in I]
    return max(I,key=d.__getitem__)

def truth(records):
    rows=[]
    for a,y in records:
        vals=[F(v) for v in a]
        rows.append(([v*guard.D/sum(vals) for v in vals],y))
    return tuple(tuple(r) for r in oracle.exact(rows)[5])

def evaluate(name,records,ops,source):
    plan=adapter.adapt(source,records)
    gate=guard.Gate(ops,plan,records=records)
    t=truth(records)
    guard.check(t==gate.truth,'independent solution')
    groups=defaultdict(Counter)
    widths=[]
    for key,row in cases(t):
        means=gate.exact(row)
        j=max(I,key=means.__getitem__)
        unique=means.count(means[j])==1
        first,second=gate.intervals(row)
        for pred,lo,hi,u in (first,second):
            guard.check(all(a<=v*u<=b for a,v,b in zip(lo,means,hi,strict=True)),'enclosure')
            guard.check(pred==-1 or (pred==j and unique),'unsafe acceptance')
        stage='column' if first[0]>=0 else ('moment' if second[0]>=0 else 'reject')
        widths.append([max(b-a for a,b in zip(l,h))/unit for _,l,h,unit in (first,second)])
        guess=naive(plan,row)
        c=groups[key]
        c.update(dict(rows=1,exact_ties=int(not unique),naive_diff=int(guess!=j),
                      naive_strict_miss=int(guess!=j and unique),
                      corrected_by_second=int(stage=='moment' and guess!=j),
                      moment_solo=int(second[0]>=0),unsafe=0))
        c[stage]+=1
    return dict(groups={k:dict(v) for k,v in groups.items()},
                max_width=[max(v) for v in zip(*widths)],train_non_grid=bool(plan['input_extra']))

def main(ops):
    source=memory.interpreter()
    result={k:evaluate(k,rec,ops,source) for k,rec in examples()}
    groups=defaultdict(Counter)
    total=Counter()
    for v in result.values():
        for name,r in v['groups'].items():
            groups[name].update(r)
            total.update(r)
    files=['guard.hia','guard.py','probe.py','emit_guard.py','PROTOCOL.md','study.py']
    other=['common.py','adapter.py','engine.py','memory.py','oracle.py','stress.py','emit.py','channel.hia']
    paths=[HERE/k for k in files]+[HERE.parent/'channel_native'/k for k in other]+[HERE.parent/'wb_native/interpreter.py']
    return dict(files={str(p.relative_to(HERE.parent)):guard.sha256(p.read_bytes()).hexdigest() for p in paths},
                seed=SEED,abi=probe.validate(ops),plans=len(result),groups={k:dict(v) for k,v in groups.items()},
                total=dict(total),families=result)

if __name__=='__main__':
    if not __debug__:
        raise ValueError('checks must remain enabled')
    if '--native' in sys.argv:
        with tempfile.TemporaryDirectory() as tmp:
            ops,proof=guard.compile_kernel(tmp)
            result=main(ops)
            result['compiler']=proof
    else:
        result=main(probe.local())
    print(json.dumps(result,indent=2,sort_keys=True,allow_nan=False))
