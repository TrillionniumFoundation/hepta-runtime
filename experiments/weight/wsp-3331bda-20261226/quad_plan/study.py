"""Synthetic performance and correctness controls for the quartet planner."""
from itertools import combinations,islice
from pathlib import Path
from statistics import median
from struct import pack
from time import process_time_ns
from random import Random
import argparse,json
from quad import Engine,rank,unrank,require,sha,C,TOP,_parse,_encode
from quademit import ROOT,TOTAL,N,WORK,OUT,SIZE,ROW,INDEX,MAX,T

FILES=('quademit.py','quad.hia','quadbuild.py','quad.py','sources.json','PROTOCOL.zh.md','study.py')
FULL=((1<<TOTAL)-1).to_bytes(SIZE,'little')
EMPTY=bytes(SIZE)


def digest(value):
    return sha(json.dumps(value,sort_keys=True,separators=(',',':')).encode())


def naive(rows):
    # Exact Python integers. No scaling, sorting, suffix tests or plan reuse.
    data=bytearray(SIZE)
    for p,(i,j,k,l) in enumerate(combinations(range(N),4)):
        for q,r in rows:
            if q[i]+q[j]+q[k]+q[l]<r:
                break
        else:
            data[p>>3]|=1<<(p&7)
    return bytes(data)


def must(i):
    return [int(j==i) for j in range(N)],1


def one(t):
    result=bytearray(SIZE)
    k=rank(*t)
    result[k//8]|=1<<(k%8)
    return bytes(result)


def exclude(t):
    return [int(j not in t) for j in range(N)],1


def independent(rows):
    words=b''.join(v.to_bytes(13,'little') for q,r in rows for v in (*q,r))
    return [sha(pack('<8sII',tag,N,len(rows))+words) for tag in (b'QUADS001',b'TRIPLES1')]


def check(p,rows,expected):
    t=p.first()
    a,mask=p.enumerate()
    bits=int.from_bytes(expected,'little')
    need=bits.bit_count()
    candidate=unrank((bits&-bits).bit_length()-1) if bits else None
    require(mask==expected and a['mask_sha256']==sha(mask),'all bits')
    require(a['rows']==len(rows) and a['total']==TOTAL and a['remaining']==need and
            a['covered']==TOTAL-need and a['complete']==(need==0),'count')
    require(t==candidate==p.first() and a['example']==(list(t) if t else None),'earliest')
    require([a['input_sha256'],a['triple_input_sha256']]==independent(rows),'input binding')
    require(next(p.survivors(),None)==t,'first enumeration')
    if need<=100:
        members=list(p.survivors())
        require(len(members)==need and members==sorted(set(members)) and
                all((bits>>rank(*q))&1 for q in members),'all remaining')
    a['stages'].clear()
    require(p.certify()['stages'],'receipt isolation')
    return p.certify()


def fixed(e):
    cases={}
    a,b=[0]*N,[TOP]*N
    for name,q,r,mask in [('zero',a,0,FULL),('none',a,1,EMPTY),('overflow',b,TOP,FULL),
                         ('quarter',[TOP//4]*N,TOP,FULL),('below',[TOP//4-1]*N,TOP,EMPTY)]:
        rows=[(q,r)]
        cases[name]=check(e.prepare(rows),rows,mask)
    rng=Random(9393513)
    for z,t in enumerate([(0,1,2,3),(97,98,99,100),(20,33,82,93),(6,28,60,77)]):
        rows=[must(i) for i in t]
        rng.shuffle(rows)
        p=e.prepare(rows)
        cases['single_'+str(z)]=check(p,rows,one(t))
        extra=[exclude(t)]
        cases['zero_'+str(z)]=check(p.extend(extra),rows+extra,EMPTY)
        require(p.first()==t,'parent invalidated')
    # Four low limbs just below 2^48 must be carried into the high part.
    target=(0,1,2,3)
    q=[(1<<48)-1]*3+[(1<<48)-5]+[TOP]*97
    threshold=sum(q[:4])
    for d in (-1,0,1):
        rows=[(q,threshold+d)]
        mask=bytes([FULL[0]^1])+FULL[1:] if d==1 else FULL
        cases['carry_'+str(d)]=check(e.prepare(rows),rows,mask)
        require(cases['carry_'+str(d)]['stages'][0]['exact']>=int(d==1),'carry fallback')
    # Each row removes one, including bits on both sides of byte boundaries.
    ranks=[0,7,8,15,16,TOTAL-1]+rng.sample(range(17,TOTAL-2),194)
    rows=[exclude(unrank(r)) for r in ranks]
    wanted=bytearray(FULL)
    for r in ranks:
        wanted[r>>3]^=1<<(r&7)
    cases['sparse_200']=check(e.prepare(rows),rows,bytes(wanted))
    base=[must(j) for j in (0,1,17,39)]
    for n in (500,501,1000):
        rows=base+[(a,0)]*(n-4)
        cases['cross_'+str(n)]=check(e.prepare(rows,order='natural'),rows,one((0,1,17,39)))
    # The previous prefix was already empty. A malformed fresh request must still fail.
    p=e.prepare([(a,1)])
    require(p.certify()['complete'],'empty')
    cases['inert']=check(p.extend([(b,TOP)]),[(a,1),(b,TOP)],EMPTY)
    return cases


def direct(e):
    rng=Random(31)
    q=[TOP//4+rng.randrange(-8,9) for _ in range(N)]
    sets={'near':[(q,TOP)]}
    for k in (2,5):
        sets['random_'+str(k)]=[([rng.getrandbits(95) for _ in range(N)],rng.randrange(TOP//2,TOP))
                              for _ in range(k)]
    facts={}
    costs={}
    for name,rows in sets.items():
        start=process_time_ns()
        mask=naive(rows)
        ref=process_time_ns()-start
        start=process_time_ns()
        rec=e.certify(rows)
        runtime=process_time_ns()-start
        require(rec['mask_sha256']==sha(mask),'one-shot')
        facts[name]=check(e.prepare(rows),rows,mask)
        costs[name]=dict(python=ref,planner=runtime)
        if len(rows)>1:
            alt=e.prepare(rows[::-1],order='natural',dominance=False)
            require(alt.enumerate()[1]==mask,'row permutation')
            p=e.prepare(rows[:1])
            p.certify()
            require(p.extend(rows[1:]).enumerate()[1]==mask,'incremental dense mask')
            # First-only cannot be mistaken for an exhaustive prior.
            p=e.prepare(rows[:1])
            p.first()
            require(p.extend(rows[1:]).enumerate()[1]==mask,'early extension')
    return facts,costs


def redundant(e):
    # Satisfying A implies each of the next 31 translated rows exactly.
    rng=Random(718518)
    q=[rng.randrange(2**51,TOP//3) for _ in range(N)]
    r=TOP//2
    rows=[(q,r)]
    for i in range(1,32):
        d=(1 if i%2 else -1)*((1<<48)+i)
        rows.append(([x+d for x in q],r+4*d))
    expected=naive(rows[:1])
    p=e.prepare(rows,order='natural')
    a=check(p,rows,expected)
    require(a['stages'][0]['kept']==1,'translation proof')
    b=e.certify(rows[:4],order='natural',dominance=False)
    require(b['stages'][0]['kept']==4 and b['mask_sha256']==a['mask_sha256'],'proof disabled')
    return a,b


def hard():
    rng=Random(311165)
    goal=(29,48,76,98)
    rows=[]
    for j in range(500):
        q=[rng.getrandbits(94) for _ in range(N)]
        r=sum(q[k] for k in goal)+int(j==499)
        rows.append((q,r))
    return rows,goal


def compare(e):
    rows,goal=hard()
    result={}
    timing={}
    for n in (200,500):
        subset=rows[:n]
        expected=one(goal) if n==200 else EMPTY
        start=process_time_ns()
        require(naive(subset)==expected,'independent unique survivor')
        timing[str(n)+'_python']=process_time_ns()-start
        methods=['guided','natural']
        logs={o:dict(plan=[],native=[],first=[],total=[]) for o in methods}
        for repeat in range(4):
            for order in (methods if repeat%2 else methods[::-1]):
                start=process_time_ns()
                p=e.prepare(subset,order=order)
                prep=process_time_ns()-start
                wire,count=p._panels[0]
                start=process_time_ns()
                raw=e._run(wire,count)
                cost=process_time_ns()-start
                require(raw[48:]==expected,'native mask')
                start=process_time_ns()
                first=p.first()
                early=process_time_ns()-start
                require(first==(goal if n==200 else None),'query first')
                start=process_time_ns()
                rec,mask=e.enumerate(subset,order=order)
                total=process_time_ns()-start
                require(mask==expected,'query all')
                name=str(n)+'_'+order
                require(result.setdefault(name,rec)==rec,'result changed')
                if repeat:
                    for key,v in [('plan',prep),('native',cost),('first',early),('total',total)]:
                        logs[order][key].append(v)
        for order,log in logs.items():
            timing[str(n)+'_'+order]={k:dict(ns=median(v),samples=v) for k,v in log.items()}
    p=e.prepare(rows[:200])
    p.certify()
    q=p.extend(rows[200:499])
    result['extend_499']=check(q,rows[:499],one(goal))
    result['extend_500']=check(q.extend(rows[499:]),rows,EMPTY)
    return result,timing


def negative(e):
    base=[0]*N
    host=0
    def bad(rows,**options):
        nonlocal host
        try:
            e.prepare(rows,**options)
        except (TypeError,ValueError):
            host+=1
        else:
            raise AssertionError('invalid row accepted')
    for v in (-1,TOP+1,True,'3',1.,None):
        bad([(base,v)])
        bad([(base[:-1]+[v],1)])
    for x in ([],[(base,)],[(base,0,0)],[(base[:-1],0)],[(base+[1],0)],[(base,0)]*1001):
        bad(x)
    bad([(base,1)],expected_input='0'*64)
    bad([(base,1)],order='oracle')
    try:
        e.prepare([(base,1)]*1000).extend([(base,0)])
    except ValueError:
        host+=1
    else:
        raise AssertionError('overlength extension')
    w=C.create_string_buffer(WORK)
    out=C.create_string_buffer(OUT)
    native=0
    # First row eliminates everything. Validation must still reject any later corruption.
    body=_encode(_parse([(base,1),must(10)]),False)
    def reject(rc,data=body,seed=b'',n=2,wx=w,ws=WORK,ys=OUT):
        nonlocal native
        code=e._call(data,len(data),seed,len(seed),n,wx,ws,out,ys)
        require(code==rc,('refusal',code,rc))
        native+=1
    reject(1,n=0)
    reject(1,n=501)
    reject(1,n=2+(2<<16))
    reject(2,body[:-1])
    reject(2,body+b'x')
    reject(2,seed=EMPTY[:-1])
    reject(2,ws=WORK-1)
    reject(2,ys=OUT-1)
    reject(3,seed=FULL[:-1]+b'\xff')
    reject(1<<32,bytes(MAX+1))
    reject(4<<32,wx=out)
    for pos,x in ((0,(TOP+1).to_bytes(13,'little')),(INDEX-13,(TOP+1).to_bytes(13,'little')),
                  (INDEX,b'\x01'),(INDEX+10,b'\xfb'),(INDEX+1,b'\xff'),
                  (ROW-2,b'\x01\x00'),(ROW-2,b'\x03\x00')):
        j=ROW+pos
        wire=body[:j]+x+body[j+len(x):]
        reject(4,wire)
        reject(4,wire,n=2+(1<<16))
    # If C is stricter by a single unit than A, the implication hint is invalid.
    for q,r in (([TOP//4]*N,TOP-1),([3]*N,12),(base,0)):
        wire=_encode(_parse([(q,r),(q,r+1)]),False)
        reject(4,wire[:-2]+b'\x00\x00')
    # Distinct q values touch both endpoints of the shifted difference.
    a,b=must(3),must(8)
    aa=([v*TOP for v in a[0]],TOP)
    bb=([v*TOP for v in b[0]],TOP)
    reject(4,_encode(_parse([aa,bb]),False)[:-2]+b'\x00\x00')
    return dict(host=host,native=native)


def run(folder):
    e=Engine(folder)
    facts=dict(fixed=fixed(e),malformed=negative(e))
    facts['direct'],control=direct(e)
    facts['translated']=redundant(e)
    facts['order'],bench=compare(e)
    return dict(facts=facts,semantic=digest(facts),timings=dict(direct=control,order=bench),
                binary=e.receipt['binary'],pins={name:sha((ROOT/name).read_bytes()) for name in FILES})


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--lib',type=Path,default=ROOT)
    p.add_argument('--out',type=Path)
    p.add_argument('--compare',type=Path)
    a=p.parse_args()
    result=run(a.lib)
    if a.compare:
        ref=json.loads(a.compare.read_bytes())
        require(ref['pins']==result['pins'] and ref['semantic']==result['semantic']==digest(ref['facts']),
                'semantic repeat')
    if a.out:
        with a.out.open('x') as f:
            f.write(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(result['semantic'],result['facts']['malformed'],len(result['facts']['fixed']))
    print(result['timings'])
