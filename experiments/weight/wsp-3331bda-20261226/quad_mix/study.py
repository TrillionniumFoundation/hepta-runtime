"""Independent integer checks on finite synthetic panels and prefix trees."""
from itertools import combinations
from random import Random
from pathlib import Path
from statistics import median
from time import process_time_ns
from math import comb
from struct import pack
import argparse,json
from mix import Engine,N,TOTAL,LIMIT,MORE,COEF,C,TOP,ROOT,MAX,CELL,COLS,STATE,sha,require
from mix import _queries,_wire,_values

FILES=('mixemit.py','mixture.hia','mix.py','mixbuild.py','sources.json','PROTOCOL.zh.md','study.py')


def digest(obj):
    return sha(json.dumps(obj,separators=(',',':'),sort_keys=True).encode())


def oracle(rows,mixtures):
    base=tuple((*q,r) for q,r in rows)
    extra=tuple(tuple(sum(a*v for a,v in zip(mix,column)) for column in zip(*base))
                for mix in mixtures)
    return base+extra


def direct(rows):
    total=0
    first=None
    for i,j,k,l in combinations(range(N),4):
        for q,r in rows:
            if q[i]+q[j]+q[k]+q[l]<r:
                break
        else:
            total+=1
            if first is None:
                first=[i,j,k,l]
    return total,first


def independent(fields,n,prefix):
    start=prefix[-1]+1 if prefix else 0
    d=4-len(prefix)
    row_bounds=[]
    for row in fields:
        choices=sorted(row[start:N])
        fixed=sum(row[i] for i in prefix)
        lo=fixed+sum(choices[:d])
        hi=fixed+(sum(choices[-d:]) if d else 0)
        row_bounds.append((lo,hi,row[-1]))
    def decision(t):
        if any(h<r for l,h,r in t):
            return 'reject'
        return 'all' if all(l>=r for l,h,r in t) else 'open'
    witness=next((j for j,(_,hi,r) in enumerate(row_bounds) if hi<r),None)
    return dict(prefix=prefix,single=decision(row_bounds[:n]),
                joint=decision(row_bounds),witness=witness,bounds=row_bounds)


def check(e,rows,mixtures,prefixes):
    p=e.prepare(rows,mixtures)
    exact=oracle(rows,mixtures)
    require(exact==p.fields,'combined coefficient table')
    reports=p.bounds(prefixes)
    for report,prefix in zip(reports,prefixes):
        require(report==independent(exact,len(rows),prefix),'branch envelope')
        if len(prefix)==4:
            require(report['single']==report['joint']!='open','leaf status')
    return p,reports


def example(bridge=False):
    scale=1<<91
    a=[5*scale*int(i%2==0) for i in range(N)]
    b=[scale*int(i%2==1 or (i==0 and bridge)) for i in range(N)]
    return [(a,15*scale),(b,2*scale)]


def integer_gap():
    forced=[([int(j==i) for j in range(N)],1) for i in range(3)]
    return forced+[([2*int(j>=3 and j%2==p) for j in range(N)],1) for p in range(2)]


def measure(e):
    answers={}
    costs={}
    for name,rows,expected in [('root',example(),0),('bridge',example(True),comb(50,2)*50)]:
        t=process_time_ns()
        truth=direct(rows)
        time_ref=process_time_ns()-t
        require(truth[0]==expected,'hand count')
        choices=[('raw',[]),('equal',[(1,1)]),('weighted',[(1,5)])]
        results={}
        timing={}
        for method,mixes in choices:
            p,rep=check(e,rows,mixes,[(),(0,),(1,),(0,1),(1,2),(0,1,2,3)])
            result=p.search(1)
            require((result['count'],result['first'])==truth,'control output')
            results[method]=dict(root=rep[0],left=rep[1],right=rep[2],search=result)
            timing[method]=[]
        for repeat in range(3):
            for method,mixes in (choices if repeat%2==0 else reversed(choices)):
                t=process_time_ns()
                result=e.prepare(rows,mixes).search(1)
                elapsed=process_time_ns()-t
                require(results[method]['search']==result,'determinism')
                timing[method].append(elapsed)
        require(results['equal']['root']['joint']=='open','equal weights should be insufficient')
        require(results['weighted']['root']['joint']==('open' if name=='bridge' else 'reject'),'root bound')
        require(results['weighted']['right']['joint']=='reject' and
                results['weighted']['right']['single']=='open','first-level bound')
        costs[name]=dict(direct=time_ref,**{k:dict(ns=median(v),samples=v) for k,v in timing.items()})
        answers[name]=results
    return answers,costs


def limits(e):
    rows=integer_gap()
    mixtures=[tuple([1]*len(rows)),(3,3,3,1,1),(4095,4095,4095,1,1)]
    # The average of these two leaves satisfies every linear inequality.
    fractional_support=((0,1,2,3),(0,1,2,4))
    for q,r in rows:
        require(sum(sum(q[i] for i in t) for t in fractional_support)>=2*r,'fractional obstruction')
    p,rep=check(e,rows,mixtures,[(),*fractional_support])
    require(rep[0]['joint']=='open','fractional witness')
    answer=p.search(4)
    require(answer['count']==0 and answer['direct']==0,'full tree')
    return dict(root=rep[0],search=answer)


def wide(e):
    rows=[([TOP]*N,TOP)]*LIMIT
    mixes=[[COEF]*LIMIT for _ in range(MORE)]
    prefixes=[()]+[(i,) for i in range(N-3)]
    t=process_time_ns()
    p,rep=check(e,rows,mixes,prefixes)
    elapsed=process_time_ns()-t
    ceiling=4*TOP*COEF*LIMIT
    require(rep[-1]['bounds'][-1]==(ceiling,ceiling,ceiling//4),'wide bound')
    return dict(input=p.pin,table=p.table_sha256,maximum=ceiling,bit_length=ceiling.bit_length(),
                digest=digest(rep),queries=len(rep),batches=(len(rep)+p._limit-1)//p._limit),elapsed


def random_controls(e):
    rng=Random(733511)
    results=[]
    count=0
    individual=joint=0
    for k in range(12):
        rows=[]
        for i in range(2+k%6):
            if k%3==0:
                q=[rng.getrandbits(95) for _ in range(N)]
                r=rng.getrandbits(96)
            elif k%3==1:
                q=[rng.choice((0,TOP,1,1<<48,(1<<48)-1,TOP//4,TOP//4+1)) for _ in range(N)]
                r=TOP
            else:
                q=[TOP//4+rng.randrange(-5,6) for _ in range(N)]
                r=TOP-rng.randrange(4)
            rows.append((q,r))
        mixes=[tuple(rng.randrange(1,COEF+1) for _ in rows) for _ in range(5)]
        a=[0]*len(rows)
        a[0]=1
        mixes.append(tuple(a))
        prefixes=[tuple(sorted(rng.sample(range(N-4+d),d))) for d in range(5) for _ in range(25)]
        p,rep=check(e,rows,mixes,prefixes)
        require(p.fields[0]==p.fields[-1],'unit vector')
        count+=len(rep)*(len(rows)+len(mixes))
        individual+=sum(t['single']=='reject' for t in rep)
        joint+=sum(t['joint']=='reject' for t in rep)
        results.append((p.pin,p.table_sha256,digest(rep)))
    return dict(rows_checked=count,queries=len(results)*125,single=individual,joint=joint,
                digest=digest(results))


def negative(e):
    rows=example()
    spec=[(1,5)]
    host=machine=0
    def reject_host(op):
        nonlocal host
        try:
            op()
        except (TypeError,ValueError):
            host+=1
        else:
            raise AssertionError('host accepted invalid data')
    for bad in (True,-1,TOP+1,'0',0.):
        reject_host(lambda:e.prepare([([0]*N,bad)]))
        reject_host(lambda:e.prepare([([0]*(N-1)+[bad],0)]))
    for bad in [[(1,True)],[(1,-1)],[(0,0)],[(1,COEF+1)],[(1,)],[(1,1,1)],[(1,1)]*(MORE+1)]:
        reject_host(lambda:e.prepare(rows,bad))
    reject_host(lambda:e.prepare(rows,spec,expected_input='0'*64))
    p=e.prepare(rows,spec)
    for bad in [[],[(False,)],[(98,)],[(2,1)],[(0,1,1)],[(0,1,2,3,4)]]:
        reject_host(lambda:p.bounds(bad))
    g,z=_wire(*_values(rows,spec))
    table=C.create_string_buffer(len(p._table))
    def forge(code,a=g,b=z,mode=65538,length=len(p._table)):
        nonlocal machine
        rc=e._forge(a,len(a),b,len(b),mode,table,length)
        require(rc==code,('unexpected table status',rc,code))
        machine+=1
    forge(1,mode=0)
    forge(1,mode=501)
    forge(1,mode=((MORE+1)<<16)|2)
    forge(2,a=g[:-1])
    forge(2,b=z+b'x')
    forge(2,length=len(p._table)-1)
    forge(3,b=bytes(4))
    forge(3,b=pack('<HH',1,COEF+1))
    forge(3,a=g[:-13]+(TOP+1).to_bytes(13,'little'))
    forge(3,a=(TOP+1).to_bytes(13,'little')+g[13:])
    forge(1<<32,a=bytes(MAX+1))
    raw=_queries([()])
    out=C.create_string_buffer(p._width)
    def bound(code,t=p._table,order=p._ids,q=raw,mode=65538,length=p._width):
        nonlocal machine
        rc=e._bound(t,len(t),order,len(order),q,len(q),mode,out,length)
        require(rc==code,('unexpected bound status',rc,code))
        machine+=1
    bound(1,mode=0)
    bound(2,t=p._table[:-1])
    bound(2,order=p._ids[:-1])
    bound(2,q=raw[:-1])
    bound(2,q=b'')
    bound(2,length=p._width-1)
    bound(3,t=p._table[:-1]+b'\xff')
    bound(3,order=bytes([N])+p._ids[1:])
    bound(3,order=p._ids[:1]+p._ids[:1]+p._ids[2:])
    bound(3,order=p._ids[:-2]+p._ids[-2:][::-1])
    for query in ([5,0,1,2,3],[0,0,255,255,255],[1,98,255,255,255],
                  [2,1,1,255,255],[4,0,1,2,101],[4,0,1,5,4]):
        bound(4,q=bytes(query))
    return dict(host=host,native=machine)


def run(folder):
    e=Engine(folder)
    facts=dict(negative=negative(e),fractional=limits(e),controls=random_controls(e))
    facts['maximum'],cost=wide(e)
    facts['search'],times=measure(e)
    return dict(facts=facts,semantic=digest(facts),timings=dict(search=times,maximum_including_python=cost),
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
    print(result['semantic'])
    for k,v in result['facts'].items():
        if k!='search':
            print(k,v)
        else:
            for task,variants in v.items():
                for method,record in variants.items():
                    print(task,method,record['search'])
    print(result['timings'])
