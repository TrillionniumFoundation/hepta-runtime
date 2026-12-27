"""Reflected tails and a one-sided product envelope over the same HIA core."""
from kernel import (Bound,ROOT,D,I,C,Path,POINTER,engine,need,values,sha,raw,source,propose)
from build import compile_c
from contextlib import contextmanager
import argparse,random,json,statistics,time
import oracle
import study


def sources():
    return {n:sha((ROOT/n).read_bytes()) for n in ('accelerator.py','fast.c','FAST.zh.md','traverse.c','build.py')}


def compile_fast(out):
    out=Path(out).resolve()
    code=out/'fast.so'
    compile_c(ROOT/'fast.c',code)
    rec=dict(source=sources(),binary=sha(code.read_bytes()))
    (out/'fastlib.json').write_bytes(raw(rec))
    return rec


class Fast(Bound):
    def __init__(self,base,mode):
        need(type(mode) is int and mode in (0,4,5),'mode')
        self.mode=mode
        self.api,self.meta,self.receipt=base.api,base.meta,base.receipt
        self._test=base._test
        self._point=base._point
        out=Path(base.lib._name).parent
        lib=out/'fast.so'
        self.audit_lib=json.loads((out/'fastlib.json').read_bytes())
        need(self.audit_lib==dict(source=sources(),binary=sha(lib.read_bytes())),'fast library')
        self.lib=C.CDLL(str(lib))
        self.check=self.lib.fast_audit
        self.check.argtypes=[*self._test.argtypes,POINTER]
        self.check.restype=I
        self.probe=self.lib.fast_point
        self.probe.argtypes=[*self._point.argtypes,POINTER]
        self.probe.restype=I

    def measured(self,k,v):
        t=(I*180)()
        retry=I(0)
        rc=self.check(C.byref(self.api),k,len(k),v,len(v),t,len(t),self.mode,C.byref(retry))
        return rc,t,retry.value

    def _check(self,c,p,words=5):
        if words!=5:
            return super()._check(c,p,words)
        return self.measured(c,p)[:2]

    def observe(self,counts,j,m,diagnostic=False):
        need(type(j) is int and 0<=j<=21 and type(m) is int and 0<m<=(6 if j==21 else 1)*D,
             'coordinate')
        v=values([counts]*4,21)
        retry=I(0)
        rc=self.probe(C.byref(self.api),v,21,j,m,3 if diagnostic else self.mode,C.byref(retry))
        need(rc in (0,1,2) and retry.value in (0,1),'statistic')
        return rc,retry.value

    def point(self,counts,j,m,words=5):
        if words!=5:
            return super().point(counts,j,m,words)
        return self.observe(counts,j,m)[0]


@contextmanager
def optimized(folder=ROOT,translated=False):
    with engine(folder,translated) as base:
        if translated:
            compile_fast(Path(base.lib._name).parent)
        yield base,[Fast(base,mode) for mode in (0,4,5)]


def edges(engines,k,p):
    rng=random.Random(3482571)
    cases=[]
    retries=[0]*4
    for i in range(512):
        if i%16 in (0,1,10,11):
            j=21
        else:
            j=rng.randrange(21)
        r=rng.randrange(4)
        if i%2:
            # New count, not a row from the bracket fixture.
            w=rng.randrange(1,513)
            row=[w]*21
            a,b=0,(6 if j==21 else 1)*D
            while b>a+1:
                mid=(a+b)//2
                if oracle.compare(row,j,mid):
                    a=mid
                else:
                    b=mid
            m=a
        else:
            row=k[r]
            m=p[r][j]
        v=max(1,m+(i//2%2))
        expected=oracle.compare(row,j,v)
        cases.append([row,j,v,expected])
        for idx,g in enumerate(engines+[engines[-1]]):
            got,used=g.observe(row,j,v,diagnostic=idx==3)
            need(got==expected,'boundary')
            retries[idx]+=used
    need(retries[3]>0,'unexercised fallback')
    return dict(n=len(cases),digest=sha(raw(cases)),retries=retries)


def timings(engines,k,p):
    labels=['base','reflect','single4','single5','exact']
    src=source(k)
    h=sha(src)
    cert=propose(h,p)
    times={label:[] for label in labels}
    for t in range(12):
        for i in range(len(labels)):
            j=(i+t)%len(labels)
            start=time.process_time_ns()
            yes=(engines[j].verify(src,cert,expected=h) if j<len(engines) else oracle.audit(k,p))
            elapsed=time.process_time_ns()-start
            need(yes,'timing')
            if t:
                times[labels[j]].append(elapsed)
    return {k:dict(median_ns=int(statistics.median(a)),samples=a) for k,a in times.items()}


def run(base,modes):
    k=study.fixtures()
    saved=json.loads((ROOT/'native.json').read_bytes())
    p=saved['facts']['proposal']
    need(oracle.audit(k,p),'exact')
    src=source(k)
    pin=sha(src)
    cert=propose(pin,p)
    rows=[]
    for g in modes:
        rec=g.verify(src,cert,expected=pin)
        need(rec['trace']==saved['facts']['verification']['trace'],'trace')
        rc,trace,retry=g.measured(values(k,21),values(p,22))
        need(rc==1 and rec['blocks']==trace[178],'replay')
        need(study.scattered(g)==saved['facts']['scatter'] and study.faults(g,k,p)==saved['facts']['faults'],
             'stress')
        rows.append(dict(mode=g.mode,receipt=rec,retries=retry))
    facts=dict(rows=rows,boundary=edges(modes,k,p),reference=sha(raw(saved['facts'])))
    return dict(files=sources(),program=base.meta['program'],lib=modes[0].audit_lib['binary'],
                facts=facts,digest=sha(raw(facts)),timings=timings([base]+modes,k,p))


if __name__=='__main__':
    q=argparse.ArgumentParser()
    q.add_argument('--lib',type=Path,default=ROOT)
    q.add_argument('--build',action='store_true')
    q.add_argument('--translated',action='store_true')
    q.add_argument('--out',type=Path)
    q.add_argument('--compare',type=Path)
    a=q.parse_args()
    if a.build:
        print(compile_fast(a.lib))
    with optimized(a.lib,a.translated) as pair:
        result=run(*pair)
    if a.compare:
        old=json.loads(a.compare.read_bytes())
        need(old['digest']==result['digest']==sha(raw(old['facts'])) and old['files']==result['files'],'comparison')
    print(result['digest'],result['facts']['boundary'])
    print([(q['mode'],q['receipt']['blocks'],q['retries']) for q in result['facts']['rows']])
    print({k:v['median_ns'] for k,v in result['timings'].items()})
    if a.out:
        with a.out.open('x') as fp:
            fp.write(json.dumps(result,sort_keys=True,indent=2)+'\n')
