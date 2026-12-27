"""Paired timing of the same membership kernel with and without a static contract."""
from stream import Prepared
from study import ROOT,UP,Pair,runtime,raw,bits,median,SEED,sys,Path,json,argparse,digest,sha,need,random
from flush import Refused
from statistics import median as midpoint
import time


def measure(g):
    width=512
    net=[Pair(raw([bits(.25)]*width),raw([bits(.5)]*width),(1,)),
         Pair(raw([bits(2.)]),raw([bits(1.)]),(0,))]
    rng=random.Random(SEED+91)
    observations=[]
    timings=[]
    early={}
    stash={}
    for alt in (0,1):
        bounds=[(-40,int(alt and i%2)) for i in range(width)]
        cached,setup=median(lambda:Prepared(g,net,bounds))
        early[str(alt)]=setup
        stash[alt]=(cached,bounds)
    baseline=json.loads((ROOT/'native.json').read_bytes())['facts']['scans']
    for rows in (1,16,128,512):
        buf=raw((rng.getrandbits(1)<<31)|((118+rng.getrandbits(3))<<23)|rng.getrandbits(23)
                for _ in range(rows*width))
        for alt in (0,1):
            base=baseline[len(observations)]
            need(sha(buf)==base['binding'] and int(base['heterogeneous'])==alt,'panel drift')
            fast,env=stash[alt]
            def plain():return g.scan(buf,env)
            def reuse():return fast.check(buf)
            calls=base['calls']['auto']
            n=16 if rows==1 else 4 if rows==16 else 1
            matched=[[],[]]
            for j in range(10):
                for k in (j%2,1-j%2):
                    fn=(plain,reuse)[k]
                    start=time.process_time_ns()
                    for _ in range(n):
                        answer=fn()
                    matched[k].append((time.process_time_ns()-start)//n)
                    need(answer==calls,'kernel coverage')
            t,u=(int(midpoint(v)) for v in matched)
            timings.append(dict(plain_ns=t,prepared_ns=u))
            observations.append(dict(rows=rows,heterogeneous=bool(alt),calls=calls,sha=sha(buf)))
    cases=[raw([0]*(width-1)+[bits(v)]) for v in (2.**-149,2.**-41,4.,float('inf'))]
    count=0
    for fast,env in stash.values():
        for v in cases:
            try:
                fast.check(v)
            except Refused:
                count+=1
        for v in (b'',cases[0][1:],cases[0]+b'a'):
            try:
                fast.check(v)
            except ValueError:
                count+=1
    need(count==14,'faults')
    facts=dict(observations=observations,rejections=count)
    return dict(facts=facts,summary=digest(facts),program=g.rec['program'],timings=timings,setup=early,
                files={n:sha((ROOT/n).read_bytes()) for n in ('stream.py','reuse.py','native.json','REUSE.md')})


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--lib',type=Path,default=ROOT)
    p.add_argument('--prior',type=Path,default=UP)
    p.add_argument('--translated',action='store_true')
    p.add_argument('--check',action='store_true')
    opts=p.parse_args()
    with runtime(opts.lib,opts.prior,opts.translated) as g:
        out=measure(g)
    path=ROOT/'reuse.json'
    if opts.check:
        saved=json.loads(path.read_bytes())
        need(saved['facts']==out['facts'] and saved['files']==out['files'],'reuse replay')
    else:
        with path.open('x') as f:
            f.write(json.dumps(out,sort_keys=True,indent=2)+'\n')
    print(out['timings'],out['setup'])
