"""Offline enlargement of a shared input box via monotone HIA certificate checks."""
from guard import ROOT,Guard,Rejected,need,digest,sha
from exercise import generated,SEED
from oracle import analyze,raw,pow2
from pathlib import Path
import argparse,json,time


def widen(g,layers,width,low,high,*,independent=False):
    """Expand the common lattice first and the common upper bound second."""
    need(-149<=low<=high<=128,'initial domain')
    calls=[]
    def probe(l,h):
        try:
            rec=g.certify(layers,((l,h),)*width,independent=independent)
            calls.append([l,h,'pass'])
            return rec
        except Rejected as ex:
            if ex.reason not in ('lattice','overflow','order'):
                raise
            calls.append([l,h,ex.reason])
            return None
    best=probe(low,high)
    need(best is not None,'need a feasible initial box')
    left=-150
    while low-left>1:
        mid=(left+low)//2
        r=probe(mid,high)
        if r is None:
            left=mid
        else:
            low,best=mid,r
    right=129
    while right-high>1:
        mid=(right+high)//2
        r=probe(low,mid)
        if r is None:
            right=mid
        else:
            high,best=mid,r
    return best,calls


def stress(g):
    sizes=[512,128,32,16]
    shifts=[tuple(j%9-4 if i in (1,2) else 0 for j in range(n)) for i,n in enumerate(sizes)]
    layers=[generated(SEED+i,n,m,shifts[i],shifts[i+1]) for i,(n,m) in enumerate(zip(sizes,sizes[1:]))]
    n=sizes[0]
    start=time.process_time_ns()
    cert,calls=widen(g,layers,n,-10,0)
    cpu=time.process_time_ns()-start
    l,h=cert.inputs[0]
    need(cert.layout==json.loads((ROOT/'native.json').read_bytes())['facts']['dense']['proof']['layout'],
         'different graph')
    need(analyze(layers,cert.inputs)==(cert.outputs,cert.exact_rows),'domain proof')
    adjacent=[]
    for low,high in ((l-1,h),(l,h+1)):
        if low< -149 or high>128:
            continue
        dom=((low,high),)*n
        try:
            g.certify(layers,dom)
        except Rejected as e:
            try:
                analyze(layers,dom)
            except ValueError as alt:
                need(str(alt)==e.reason,'independent classification')
                adjacent.append([low,high,e.layer,e.row,e.reason])
            else:
                raise AssertionError('mismatched oracle')
        else:
            raise AssertionError('non-maximal envelope')
    samples=[]
    for exponent in (-149,-126,-100,-80,-70,-50,-24,-10,0,8,32,64,100,127):
        x=raw([pow2(exponent)]*n)
        fits=[]
        for bounds in (((-10,0),)*n,cert.inputs):
            try:
                fits.append(g.contains(x,bounds))
            except Rejected as e:
                need(e.reason=='not_member','wrong rejection')
                fits.append(False)
        need(fits==[-10<=exponent<=0,l<=exponent<=h],'power membership')
        samples.append([exponent,*fits])
    return dict(model=cert.layout,range=[l,h],trace=list(cert.traces),steps=calls,neighbor=adjacent,
                sample=samples,strict=cert.independent),cpu


if __name__=='__main__':
    a=argparse.ArgumentParser()
    a.add_argument('--lib',type=Path,default=ROOT)
    a.add_argument('--check',action='store_true')
    opt=a.parse_args()
    g=Guard(opt.lib)
    facts,cpu=stress(g)
    out=dict(facts=facts,digest=digest(facts),cpu_ns=cpu,program=g.meta['program'],
             sources={n:sha((ROOT/n).read_bytes()) for n in ('domain.py','DOMAIN.md','native.json')})
    dest=ROOT/'domain.json'
    if opt.check:
        prior=json.loads(dest.read_bytes())
        need(all(prior[k]==v for k,v in out.items() if k!='cpu_ns'),'different result')
    else:
        with dest.open('x') as f:
            f.write(json.dumps(out,sort_keys=True,indent=2)+'\n')
    print(facts['range'],facts['neighbor'],len(facts['steps']),cpu)
