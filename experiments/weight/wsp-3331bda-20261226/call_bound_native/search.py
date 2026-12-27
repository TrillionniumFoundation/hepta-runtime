"""Integer bisection at HIA decisions. Inputs contain counts only."""
from kernel import (ROOT,I,C,POINTER,Path,engine,sha,source,values,need,raw,decode,json)
from build import compile_c
from contextlib import contextmanager
from tempfile import TemporaryDirectory
from statistics import median
import argparse,time,random


@contextmanager
def searcher(folder=ROOT,translated=False):
    with TemporaryDirectory(dir=ROOT) as tmp,engine(folder,translated) as g:
        lib=Path(tmp)/'grid.so'
        compile_c(ROOT/'search.c',lib)
        dll=C.CDLL(str(lib))
        fn=dll.solve_all
        fn.restype=I
        fn.argtypes=[C.POINTER(type(g.api)),POINTER,C.c_size_t,POINTER,C.c_size_t,POINTER,C.c_size_t]
        def solve(src,*,expected):
            need(type(src) is bytes and sha(src)==expected,'input mismatch')
            data=decode(src)
            need(type(data) is dict and 'counts' in data and source(data['counts'])==src,'shape')
            v=values(data['counts'],21)
            dest=(I*88)(*([-1]*88))
            stats=(I*5)(*([-1]*5))
            rc=fn(C.byref(g.api),v,len(v),dest,88,stats,5)
            if rc!=1:
                if list(dest)!=[-1]*88 or list(stats)!=[-1]*5:
                    raise RuntimeError('partial answer')
                raise ValueError('search refused',rc)
            p=[list(dest)[22*r:22*r+22] for r in range(4)]
            return p,dict(calls=stats[0],retries=stats[1],blocks=stats[2],audit_blocks=stats[3],
                          zeros=stats[4],counts=expected,points=sha(raw(p)))
        yield solve,g.meta['program'],sha(lib.read_bytes())


def measure(solve,counts):
    x=source(counts)
    pin=sha(x)
    first=solve(x,expected=pin)
    samples=[]
    for _ in range(5):
        start=time.process_time_ns()
        q=solve(x,expected=pin)
        samples.append(time.process_time_ns()-start)
        need(first==q,'repeat mismatch')
    return first,dict(median_ns=median(samples),samples=samples)


def run(solve):
    import oracle,study
    gen=random.Random(783821)
    k=study.fixtures()
    (p,stats),timing=measure(solve,k)
    baseline=json.loads((ROOT/'native.json').read_bytes())['facts']
    need(p==baseline['proposal'] and oracle.audit(k,p),'fixture')
    rows=[stats]
    for i in range(3):
        bound=[13,513,513][i]
        offset=[0,0,480][i]
        k=[sorted(gen.randrange(offset,bound) for _ in range(21)) for _ in range(4)]
        x=source(k)
        p,s=solve(x,expected=sha(x))
        need(oracle.audit(k,p),'other brackets')
        rows.append(s)
    faults=0
    for q in ([513]*21,[7,3]+[5]*19,[0]*20+[999]):
        x=source([k[0],k[1],k[2],q])
        try:
            solve(x,expected=sha(x))
        except ValueError as e:
            need(e.args==('search refused',-2),'other failure')
            faults+=1
    need(faults==3,'negative cases')
    facts=dict(tables=rows,rejections=faults)
    return dict(facts=facts,digest=sha(raw(facts)),timing=timing,
                pins={n:sha((ROOT/n).read_bytes()) for n in
                      ('search.py','search.c','SEARCH.zh.md','fast.c','traverse.c','native.json')})


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--lib',type=Path,default=ROOT)
    p.add_argument('--translated',action='store_true')
    p.add_argument('--out',type=Path)
    p.add_argument('--compare',type=Path)
    a=p.parse_args()
    with searcher(a.lib,a.translated) as (solve,program,binary):
        answer=run(solve)
        answer.update(program=program,binary=binary)
    if a.compare:
        old=json.loads(a.compare.read_bytes())
        need(old['digest']==answer['digest']==sha(raw(old['facts'])) and answer['pins']==old['pins'],'repeat')
    if a.out:
        with a.out.open('x') as fp:
            fp.write(json.dumps(answer,sort_keys=True,indent=2)+'\n')
    print(answer)
