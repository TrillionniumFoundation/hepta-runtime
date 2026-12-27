"""Public synthetic controls. No external state, parameters or labels."""
from fractions import Fraction as F
from math import ceil
from random import Random
from statistics import median
from struct import pack
from time import process_time_ns
from pathlib import Path
import argparse,json
from support import Engine,Refused,Q,DIV,LIMIT,ACTIVE,INT,C,sha,require,ROOT
from spemit import N,ROW,BASE,FEATURE,REM,MASS,QV,START,WORK,OUT,MUST,MAX
import oracle

FILES=('spemit.py','support.hia','spbuild.py','support.py','sources.json','PROTOCOL.zh.md',
       'oracle.py','study.py')


def digest(value):
    return sha(json.dumps(value,sort_keys=True,separators=(',',':')).encode())


def grid(bank):
    return [(i,t,c,ceil(k*Q)) for i,t,c,k in bank]


def calibrated(e,h,bank,budget,old,left):
    p=e.prepare(h,grid(bank),old,ceil(budget*Q))
    return oracle.check(p,h,bank,budget,old,left)


def fixed(e):
    cases={}
    z=[0.]*49
    one=[1.]+z[1:]
    tiny=[2.**-129]+z[1:]
    old=list(range(49,95))
    def add(name,h,bank,rem=F(1),left=None,allowed=old):
        terms={0:1} if left is None else left
        value=calibrated(e,h,bank,rem,allowed,terms)
        cases[name]=value
        return value
    a=[(0,1,0,F(-1))]
    add('zero',[z],[(0,1,0,F())])
    add('nonpositive',[z],[(0,2,3,F(2))])
    add('bias',[one],a)
    add('projection',[one],a,allowed=list(range(46)))
    add('zero_normal',[z],[(0,5,4,F(-1))])
    add('closed_endpoint',[one],a,F(1,64))
    add('mass',[one],a,left={0:INT})
    add('cancel',[one],a+[(0,0,1,F(-1))],left={0:INT//2,1:INT//2})
    add('almost',[one],a+[(0,0,1,F(-1))],left={0:INT//2,1:INT//2+1})
    add('threeterms',[one],[(0,1,2,F(-3)),(0,2,3,F(1)),(0,3,1,F(1))],
        left={0:1,1:1,2:1})
    add('negative',[[-1.]*49],[(0,2,1,F(-1))])
    add('sticky',[one,tiny],a+[(1,0,1,F(-1))],left={0:1,1:1})
    add('budget',[z],[(0,1,3,F(-1,3))],F(1,9))
    add('subnormal',[[5e-324,-5e-324,-0.]+z[3:]],[(0,1,3,F(-1))],left={0:INT})
    add('constant_limit',[z],[(0,4,0,F(1024)),(0,0,4,F(-1024))],
        left={0:1<<58,1:(1<<58)+1})
    varied=[F(1,2**k) for k in range(45,141,2)]+[F(1)]
    add('across_limbs',[varied],a,left={0:INT})
    weights={i:(1<<57)-1 for i in range(64)}
    weights[0]+=63
    add('support_limit',[one],a*64,left=weights)
    require(cases['bias']['remaining']==DIV and cases['projection']['remaining']==0,'projection')
    require(cases['closed_endpoint']['remaining']==LIMIT and cases['mass']==cases['bias'],'boundary')
    require(cases['sticky']['larger_columns']==1 and cases['budget']['threshold_loss']==1,
            'directed rounding')
    # A lower-rounded, incorrectly supplied intercept is algebraically valid
    # for a different problem. The raw algebra cannot establish its origin.
    k=F(-1)+F(1,3*Q)
    right=e.prepare([one],[(0,1,0,ceil(k*Q))],old,Q).derive({0:1})[1]
    wrong=e.prepare([one],[(0,1,0,-Q)],old,Q).derive({0:1})[1]
    require(wrong==DIV and right==DIV-1,'entry boundary')
    return cases


def random_panels(e):
    rng=Random(55532097)
    records=[]
    for i in range(6):
        def value():
            if i==0:
                return rng.uniform(-1.,1.)
            if i%2:
                return rng.choice([0.,-0.,1.,-1.,5e-324,-5e-324,2.**-128,-2.**-129,
                                   2.**-53,-.9999999999999999])
            return rng.uniform(-1.,1.)*2.**-rng.randrange(0,220)
        h=[[value() for _ in range(49)] for _ in range(12)]
        bank=[]
        for _ in range(72):
            a,c=rng.sample(range(6),2)
            bank.append((rng.randrange(len(h)),a,c,F(rng.randrange(-200,101),113)))
        rem=F(rng.randrange(31,101),103)
        old=sorted(rng.sample(range(N),46))
        p=e.prepare(h,grid(bank),old,ceil(rem*Q))
        items=[]
        for size in (1,2,3,5,8,16,32,64):
            left={r:rng.randint(1,2**56) for r in rng.sample(range(len(bank)),size)}
            records.append(oracle.check(p,h,bank,rem,old,left))
            items.append(left)
        results,info=p.batch(items)
        scaled=[{k:v*2 for k,v in item.items()} for item in items]
        twice,_=p.batch(scaled)
        require(results==twice,'exact mass normalization')
        require(info['terms']==131 and info['max_terms']==64,'batch readback')
    return dict(queries=len(records),saturated=sum(x['remaining']==0 for x in records),
                larger_columns=sum(x['larger_columns'] for x in records),
                digest=digest(records))


def negative(e):
    h=[[1.]+[0.]*48]
    bank=[(0,1,0,-Q),(0,2,1,0)]
    old=list(range(49,95))
    p=e.prepare(h,bank,old,Q)
    host=native=0
    def bad(fn):
        nonlocal host
        try:
            fn()
        except (TypeError,ValueError):
            host+=1
        else:
            raise AssertionError('invalid input accepted')
    for v in (True,1.1,-1.1,float('nan'),float('inf')):
        bad(lambda:e.prepare([[v]+[0.]*48],bank,old,Q))
    for v in (True,-1,0,Q+1,1.):
        bad(lambda:e.prepare(h,bank,old,v))
    for v in (old[:-1],old[::-1],old[:45]+[147],old[:45]+[old[0]]):
        bad(lambda:e.prepare(h,bank,v,Q))
    for v in ((1,1,0,0),(0,2,2,0),(0,6,1,0),(0,1,0,1024*Q+1),(0,1,0,True)):
        bad(lambda:e.prepare(h,[v],old,Q))
    for left in ({},{0:0},{1:-1},{2:1},{0:True},{0:1.},{0:INT,1:1},{0:INT+1}):
        bad(lambda:p.derive(left))
    bad(lambda:e.prepare(h,bank,old,Q,expected_input='0'*64))
    bad(lambda:e.prepare(h,bank*33,old,Q).derive({i:1 for i in range(65)}))
    bad(lambda:e.prepare(h,bank,old,Q//128).derive({0:1}))
    q=p._proposal({0:1})[0]
    x,g=p._h,p._g
    work=C.create_string_buffer(WORK)
    def replace(data,i,part):
        return data[:i]+part+data[i+len(part):]
    def reject(code,h=x,b=g,v=q,width=WORK):
        nonlocal native
        rc=e._call(h,len(h),b,len(b),v,len(v),work,width)
        require(rc==code,('unexpected refusal',rc,code))
        native+=1
    reject(1,h=x[:-1])
    reject(1,b=g[:BASE])
    reject(1,v=q[:-1])
    reject(1,width=WORK-1)
    reject(2,v=q+b'x')
    reject(2,b=g+b'x')
    reject(2,h=x+b'x')
    reject(1<<32,h=bytes(MAX+1))
    for v in (1.0000000000000002,-2.,float('nan'),float('inf')):
        reject(3,h=replace(x,0,pack('<d',v)))
    for k,s in ((0,pack('<H',1)),(2,b'\x06'),(3,b'\x01'),(4,b'\x02'),
                (5,((1024*Q)+1).to_bytes(18,'little')),(5,bytes(18))):
        reject(3,b=replace(g,BASE+k,s))
    for body in (pack('<HQ',0,0),pack('<HQ',0,1<<63),pack('<HQ',2,1),
                 pack('<HQHQ',0,1,0,2),pack('<HQHQ',1,1,0,2),pack('<HQHQ',0,INT,1,1)):
        reject(3,v=q[:START]+body)
    for budget in (0,Q+1):
        reject(4,b=replace(g,REM,budget.to_bytes(18,'little')))
    for d in (-1,1):
        reject(4,v=replace(q,0,(DIV+d).to_bytes(QV,'little')))
        reject(5,v=replace(q,QV,(DIV+d).to_bytes(12,'little')))
    reject(5,v=replace(q,QV+12*49,(1).to_bytes(12,'little')))
    reject(5,b=replace(g,0,b'\x02'))
    reject(5,b=replace(g,0,b'\x01'))
    reject(5,b=replace(g,49,b'\x00'))
    return dict(host=host,native=native)


def throughput(e):
    rng=Random(477812)
    h=[[rng.uniform(-1.,1.) for _ in range(48)]+[1.] for i in range(1024)]
    bank=[]
    for _ in range(3072):
        t,c=rng.sample(range(6),2)
        bank.append((rng.randrange(len(h)),t,c,rng.randrange(-2*Q,Q)))
    old=sorted(rng.sample(range(N),46))
    u=[{i:rng.randint(1,2**54) for i in rng.sample(range(len(bank)),32)} for _ in range(256)]
    t=process_time_ns()
    p=e.prepare(h,bank,old,3*Q//4)
    prep=process_time_ns()-t
    raw=[p._proposal(a)[0] for a in u]
    rows,summary=p.batch(u)
    native=[]
    total=[]
    for _ in range(3):
        t=process_time_ns()
        code=__import__('hashlib').sha256()
        for q in raw:
            code.update(e._run(p._h,p._g,q)[MUST:])
        native.append(process_time_ns()-t)
        require(code.hexdigest()==summary['output_sha256'],'native output')
        t=process_time_ns()
        results,info=p.batch(u)
        total.append(process_time_ns()-t)
        require(info==summary and results==rows,'batch repeat')
    return summary,dict(prepare=prep,native=median(native),total=median(total),native_runs=native,batch_runs=total)


def run(folder):
    e=Engine(folder)
    facts=dict(fixed=fixed(e),random=random_panels(e),failures=negative(e))
    facts['throughput'],times=throughput(e)
    return dict(facts=facts,semantic=digest(facts),timings=times,
                binary=e.receipt['binary'],pins={name:sha((ROOT/name).read_bytes()) for name in FILES})


if __name__=='__main__':
    a=argparse.ArgumentParser()
    a.add_argument('--lib',type=Path,default=ROOT)
    a.add_argument('--out',type=Path)
    a.add_argument('--compare',type=Path)
    options=a.parse_args()
    result=run(options.lib)
    if options.compare:
        ref=json.loads(options.compare.read_bytes())
        require(ref['pins']==result['pins'] and ref['semantic']==result['semantic']==digest(ref['facts']),
                'semantic repeat')
    if options.out:
        with options.out.open('x') as f:
            f.write(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(result['semantic'],result['facts'],result['timings'])
