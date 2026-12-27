"""Public synthetic stress. Only the reference path computes exact solutions."""
from collections import Counter
from fractions import Fraction as F
from pathlib import Path
import inspect
import json
import math
import statistics
import sys
import tempfile
import time
import refine as r

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'channel_guard'))
import guard
import probe
import study
from guard import check

def local():
    sys.path.insert(0,str(HERE.parent/'wb_native'))
    from interpreter import parse
    return parse((HERE/'refine.hia').read_bytes())

def operation(ops,weights,lo,hi):
    n,d=guard.ratios(weights)
    code,rem=guard.encode(n,d,r.D)
    tv=(sum(max(0,v) for v in rem)+d-1)//d
    def dot(mat,j):
        return sum(code[i]*mat[i][j] for i in r.I)//r.D
    return ([max(0,dot(lo,j)-tv) for j in r.I],
            [min(r.D,dot(hi,j)+tv+1) for j in r.I])

def evaluate(ops,base,solver,name,records,timing):
    plan=study.adapter.adapt(solver,records)
    gate=guard.Gate(base,plan)
    start=time.process_time_ns()
    tier=r.Tier3(ops,plan,records)
    timing['install'].append(time.process_time_ns()-start)
    start=time.process_time_ns()
    target=study.truth(records)
    timing['oracle'].append(time.process_time_ns()-start)
    check(all(tier.lo[i][j]<=target[i][j]*r.D<=tier.hi[i][j] for i in r.I for j in r.I),
          'vertex certificate')
    c=Counter()
    for key,row in study.cases(target):
        a,den=guard.ratios(row)
        s=[sum(a[i]*target[i][j] for i in r.I)/den for j in r.I]
        j=max(r.I,key=s.__getitem__)
        unique=s.count(s[j])==1
        before=gate.decide(row)['label']
        k,lo,hi,d=tier.intervals(row)
        check((lo,hi)==operation(ops,row,tier.lo,tier.hi),'HIA vs arbitrary integer')
        check(all(lo[h]<=s[h]*d<=hi[h] for h in r.I),'containment')
        check(k==-1 or (unique and k==j),'false positive')
        check(before==-1 or (k==before and j==before),'nested set')
        check((k!=-1)==any(lo[h]>max(hi[:h]+hi[h+1:]) for h in r.I),'strict argmax')
        if before==-1:
            start=time.process_time_ns()
            result=tier.fast(row)
            timing['service'].append(time.process_time_ns()-start)
            check(result==k,'fast dispatch')
        c.update(dict(rows=1,prior_rejected=int(before==-1),unique=int(unique),
                      newly_proved=int(before==-1 and k!=-1),unresolved=int(k==-1),
                      strict_unresolved=int(unique and k==-1),wrong=0))
    return dict(counts=dict(c),bounds=tier.audit),tier,target

def tiny(tier,target):
    proof={}
    for sign in (-1,1):
        counts=[]
        for k in range(1,151):
            row=[F(1),F(1)+F(sign,1<<k)]+[F(0)]*5
            j=tier.fast(row)
            s=[target[0][i]+row[1]*target[1][i] for i in r.I]
            actual=max(r.I,key=s.__getitem__)
            check(s.count(s[actual])==1 and j in (-1,actual),'tiny margin')
            if j>=0:
                counts.append(k)
        proof[str(sign)]=dict(accepted=len(counts),largest=max(counts),
                             contiguous=counts==list(range(1,max(counts)+1)))
    check(tier.fast([1,1]+[0]*5)==-1,'tie')
    probe_row=[math.nextafter(1.,0.),1.]+[0.]*5
    check(tier.fast(probe_row)==1,'FP64 adjacent pair')
    # A third coordinate is unaffected by the swap of the first two classes.
    almost=[0.,2.**-1074,1.]+[0.]*4
    exact=[F(almost[1])*target[1][j]+target[2][j] for j in r.I]
    check(max(r.I,key=exact.__getitem__)==1 and exact[1]>exact[0],'strict near tie')
    check(tier.fast(almost)==-1,'subnormal must abstain')
    return dict(dyadic=proof,dyadic_probes=300,tie_refused=True,
                fp64_adjacent=True,strict_subnormal_refused=True)

def run(ops):
    base=probe.local()
    solver=study.memory.interpreter()
    detail={}
    totals=Counter()
    timing=dict(install=[],oracle=[],service=[])
    for name,rows in study.examples():
        result,inst,truth=evaluate(ops,base,solver,name,rows,timing)
        totals.update(result['counts'])
        if name=='symmetric':
            boundary=tiny(inst,truth)
        detail[name]=result
    check(totals['rows']==2586 and totals['prior_rejected']==642,'previous coverage')
    pins=['refine.py','refine.hia','benchmark.py','PROTOCOL.md']
    deps=['guard.py','study.py','guard.hia']
    files=[HERE/k for k in pins]+[HERE.parent/'channel_guard'/k for k in deps]
    return dict(inputs={str(p.relative_to(HERE.parent)):guard.sha256(p.read_bytes()).hexdigest() for p in files},
                total=dict(totals),families=detail,boundary=boundary,
                median_cpu_us={k:statistics.median(v)/1000 for k,v in timing.items()})

if __name__=='__main__':
    check(__debug__,'enable checks')
    if '--native' in sys.argv:
        with tempfile.TemporaryDirectory() as tmp:
            ops,proof=r.compile_kernel(tmp)
            result=run(ops)
            result['compiler']=proof
    else:
        result=run(local())
    print(json.dumps(result,allow_nan=False,sort_keys=True,separators=(',',':')))
