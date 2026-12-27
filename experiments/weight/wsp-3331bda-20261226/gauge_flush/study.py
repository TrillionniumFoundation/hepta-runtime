"""Frozen synthetic stress, trusted HIA recovery, SSE evidence and scan timing."""
from flush import ROOT,UP,Pair,Refused,Rejected,runtime,digest,sha,need
from sse_probe import cases,bits
from pathlib import Path
from dataclasses import asdict
from collections import Counter
from array import array
from struct import pack,unpack
import argparse,random,subprocess,time,statistics,json,sys,platform

SEED=4860170


def raw(words):
    return array('I',words).tobytes()


def data(values):
    return raw(bits(x) for x in values)


def graph(a,b,k):
    return [Pair(data(a),data(x*2.**k for x in a),(k,)),
            Pair(data([b]),data([b*2.**-k]),(0,))]


def sse(g):
    run=subprocess.run([sys.executable,'-B',str(ROOT/'sse_probe.py'),str(g.folder)],check=True,
                       stdout=subprocess.PIPE,text=True,timeout=30)
    result=json.loads(run.stdout)
    expected=dict(input='input_subnormal',parameter='weight_subnormal',hidden='partial_risk',
                  cancellation='partial_risk',conservative='partial_risk',least_normal='pass',safe='pass')
    for tag,(a,b,k,x) in cases().items():
        answer=result[tag]
        specimen=data(x)
        layers=graph(a,b,k)
        dom=g.profile(specimen,len(x))
        old=g.base.certify(layers,dom)
        need(g.base.contains(specimen,dom),'old check')
        answer['gradual_independent']=old.independent
        try:
            proof=g.certify(layers,dom)
            need(g.verify(layers,specimen,proof),'verify')
            verdict='pass'
        except Refused as exc:
            verdict=exc.reason
        need(verdict==expected[tag],'wrong reason')
        need(not answer['pairs'] or verdict!='pass','unsafe permit')
        answer['verdict']=verdict
    need(sum(v['pairs'] for v in result.values())==40,'unexpected hardware behavior')
    return result


def truth(buf,env,robust):
    for i,w in enumerate(array('I',buf)):
        h=w&0x7fffffff
        if not h:
            continue
        if (robust and h<0x800000) or h>=0x7f800000:
            return False
        bound=env[i%len(env)]
        if bound is None:
            return False
        low,high=bound
        value=unpack('<f',pack('<I',h))[0]
        p,q=value.as_integer_ratio()
        if value>2.**high or (p<<max(0,-low))%(q<<max(0,low)):
            return False
    return True


def stress(g):
    rng=random.Random(SEED)
    logs=[]
    stats=Counter()
    def test(buf,env):
        row=[sha(buf),env]
        for robust in (False,True):
            yes=truth(buf,env,robust)
            mode='robust' if robust else 'gradual'
            stats[mode+'_pass' if yes else mode+'_reject']+=1
            row.append(yes)
            for method in ('word','group','auto'):
                try:
                    g.scan(buf,env,robust=robust,method=method)
                    got=True
                except Refused:
                    got=False
                need(got==yes,'membership disagreement')
            if not robust:
                try:
                    got=g.base.contains(buf,env)
                except Rejected:
                    got=False
                need(got==yes,'original membership')
        logs.append(row)
    fixture=[0,0x80000000,1,2,3,0x7fffff,0x800000,0x800001,0x7f7fffff,0x7f800000,0xff800001]
    for x in fixture:
        for env in [None,(-149,128),(-149,-148),(-126,2),(0,0)]:
            test(raw([x]),[env])
    test(raw([1,2]),[(-149,-148)])
    test(raw([0,0x80000000,0,0]),[None,None])
    for j in range(1024):
        width=1+rng.getrandbits(3)
        length=1+rng.getrandbits(7)
        env=[]
        for i in range(width):
            hi=rng.getrandbits(32)%278-149
            low=max(-149,hi-rng.getrandbits(6))
            env.append((low,hi))
        if j%2==0:
            env=env[:1]*width
        vals=[]
        for i in range(width*length):
            low,hi=env[i%width]
            v=low+rng.getrandbits(32)%(min(hi,127)-low+1)
            vals.append(bits(2.**v)|(rng.getrandbits(1)<<31))
        if j%4==1:
            vals[-1]=rng.getrandbits(32)
        if j%4==2:
            vals[-1]|=1
        if j%17==0:
            vals[-1]=fixture[rng.getrandbits(32)%len(fixture)]
        test(raw(vals),env)
    return dict(cases=len(logs),trace=digest(logs),counts=dict(stats))


def median(fn,n=7):
    ns=[]
    for _ in range(n):
        start=time.process_time_ns()
        ans=fn()
        ns.append(time.process_time_ns()-start)
    return ans,int(statistics.median(ns))


def timing(g):
    rng=random.Random(SEED+91)
    results=[]
    costs=[]
    width=512
    for rows in (1,16,128,512):
        buff=raw((rng.getrandbits(1)<<31)|((118+rng.getrandbits(3))<<23)|
                 rng.getrandbits(23) for _ in range(rows*width))
        for alternating in (False,True):
            env=[(-40,int(alternating and i%2)) for i in range(width)]
            need(truth(buff,env,True),'benchmark input')
            row=dict(rows=rows,words=width*rows,heterogeneous=alternating,binding=sha(buff))
            calls={}
            latencies={}
            for key in ('original','word','group','auto'):
                def compute():
                    if key=='original':
                        need(g.base.contains(buff,env),'original')
                        return len(buff)//4
                    return g.scan(buff,env,method=key)
                count,elapsed=median(compute)
                calls[key]=count
                latencies[key]=elapsed
            results.append(dict(row,calls=calls))
            costs.append(latencies)
    return results,costs


def dense(g):
    sizes=[512,128,32,16]
    steps=[tuple(i%9-4 if j in (1,2) else 0 for i in range(n)) for j,n in enumerate(sizes)]
    layers=[]
    for t,(n,m) in enumerate(zip(sizes,sizes[1:])):
        rng=random.Random(170240621+t)
        a,b=array('I'),array('I')
        for j in range(m):
            for i in range(n):
                e=116+rng.getrandbits(3)
                q=(rng.getrandbits(1)<<31)|(e<<23)|rng.getrandbits(23)
                a.append(q)
                b.append(q+((steps[t+1][j]-steps[t][i])<<23))
        layers.append(Pair(a.tobytes(),b.tobytes(),steps[t+1]))
    n=sizes[0]
    base=((-10,0),)*n
    rec,aug_ns=median(lambda:g.certify(layers,base),5)
    orig,old_ns=median(lambda:g.base.certify(layers,base),5)
    need(rec.graph==orig,'parent mismatch')
    def expand(fn):
        history=[]
        def attempt(l,h):
            try:
                fn(layers,((l,h),)*n)
                v='pass'
            except (Refused,Rejected) as e:
                v=e.reason
            history.append([l,h,v])
            return v=='pass'
        l,h=-10,0
        left,right=-150,129
        while l-left>1:
            mid=(l+left)//2
            if attempt(mid,h):
                l=mid
            else:
                left=mid
        while right-h>1:
            mid=(h+right)//2
            if attempt(l,mid):
                h=mid
            else:
                right=mid
        need(attempt(l,h) and not attempt(l-1,h) and not attempt(l,h+1),'neighbor checks')
        return dict(bounds=[l,h],trace=history)
    return dict(base=orig.layout,gradual=expand(g.base.certify),robust=expand(g.certify)),dict(
                original_ns=old_ns,additional_guards_ns=aug_ns)


def execute(g):
    s=sse(g)
    small=stress(g)
    model,model_times=dense(g)
    panel,times=timing(g)
    facts=dict(sse=s,stress=small,dense=model,scans=panel)
    return dict(facts=facts,summary=digest(facts),timing=dict(scan_ns=times,model=model_times),
                python=platform.python_version(),program=g.rec['program'],lib=g.rec['binary'],
                parent=g.base.meta['program'],loop=g.loop['binary'],
                pins={n:sha((ROOT/n).read_bytes()) for n in ('study.py','sse_probe.py','flush.py',
                      'group.c','flush.hia','build_flush.py','emit_flush.py')})


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--lib',type=Path,default=ROOT)
    p.add_argument('--prior',type=Path,default=UP)
    p.add_argument('--translated',action='store_true')
    p.add_argument('--compare',type=Path)
    p.add_argument('--out',type=Path)
    opts=p.parse_args()
    with runtime(opts.lib,opts.prior,opts.translated) as g:
        result=execute(g)
    if opts.compare:
        old=json.loads(opts.compare.read_bytes())
        need(old['pins']==result['pins'] and digest(old['facts'])==result['summary']==old['summary'],'repeat')
    if opts.out:
        with opts.out.open('x') as f:
            f.write(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(result['summary'],result['facts']['stress'],result['facts']['dense']['robust']['bounds'])
    print(result['timing'])
