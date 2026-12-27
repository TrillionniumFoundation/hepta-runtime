"""Synthetic full-domain products, finite recurrences and root change identities."""
from pathlib import Path
from random import Random
from statistics import median
from time import process_time_ns
from struct import pack
from copy import deepcopy
import argparse,json
from recur import Engine,Refused,Q,H,HIGH,LOW,C,MAX,OH,HEAD,EVENT,ROOT,CAP,_encode
from recbuild import require,sha
from reference import Wide,product,values,decomposition

FILES=('recemit.py','recur.hia','recbuild.py','recur.py','reference.py','wide.c','sources.json',
       'PROTOCOL.zh.md','study.py')
SEED=4490191


def digest(v):
    return sha(json.dumps(v,sort_keys=True,separators=(',',':')).encode())


def multiplications(e,wide):
    values0=(LOW,LOW+1,-Q-1,-Q,-H-1,-H,-65537,-65535,-3,-1,0,1,3,65535,65537,H,H+1,Q,Q+1,HIGH-1,HIGH)
    pairs=[(a,b) for a in values0 for b in values0]
    # Exactly half a raw unit beyond each signed endpoint.
    a,b=Q+1,H*(Q-1)
    c,d=274177*H,67280421310721
    require(a*b==HIGH*Q+H and -c*d==LOW*Q-H,'endpoint products')
    edges=[(a,b),(-a,b),(-c,d),(c,d),(LOW,-Q),(LOW,Q),(HIGH,Q),(-3,H),(1,H)]
    pairs.extend(edges)
    pairs.extend((j,m*H) for j in range(-257,258,2) for m in (-3,-1,1,3))
    rng=Random(SEED)
    for i in range(66000):
        x=rng.randint(LOW,HIGH)
        if i%3==0:
            y=rng.randint(LOW,HIGH)
        elif i%3==1:
            y=rng.randint(-Q,Q)
        else:
            x=rng.randint(-2**47,2**47)
            y=rng.randint(-2**47,2**47)
        pairs.append((x,y))
    truths=[product(*pair) for pair in pairs]
    result=e.products(pairs)
    require(result==truths==wide.products(pairs),'multiplication')
    signed=e.products(edges)
    require(signed==[None,LOW,LOW,None,None,LOW,HIGH,-2,0],'ties at signed boundary')
    return dict(count=len(pairs),overflow=truths.count(None),exact_half=sum(abs(x*y)%Q==H for x,y in pairs),
                signed=signed,digest=digest(truths))


def path_list():
    d=3435973837
    events=[(Q//2,d),(Q//4,d)]
    return dict(two=(events,Q,-8*Q,8*Q),negative=([(-i,j) for i,j in events],-Q,-8*Q,8*Q),
        zero=([(1,0),(-2,0),(3,0)],4,-4,4),unit=([(x,Q) for x,_ in events],Q,-8*Q,8*Q),
        clipped=(events,Q,-8*Q,Q),low=([(LOW,Q)]*2,LOW,LOW,HIGH),
        high=([(HIGH,Q)]*2,HIGH,LOW,HIGH),
        exact_max=([(HIGH-1,Q)],1,LOW,HIGH),exact_min=([(LOW+1,Q)],-1,LOW,HIGH),
        positive_interval=([(10,Q),(7,H)],8,3,11),
        negative_interval=([(-19,Q),(-7,H)],-9,-21,-5),
        alternate=([(LOW,Q),(HIGH,Q),(LOW+1,H),(HIGH-1,H)]*128,HIGH,LOW,HIGH))


def validate(wide,path,item):
    truth=values(path)
    rc,v,c,tags=wide.path(path)
    require(item==truth,'fraction path')
    require((rc,v,c,tags)==(item['projection_count'],item['values'],
            item['continuations'],item['projections']),'wide path')


def fixed(e,wide):
    cases=path_list()
    out={}
    saved=deepcopy(cases)
    for key,p in cases.items():
        result=e.evaluate(*p)
        validate(wide,p,result)
        out[key]=dict(root=result['root'],terminal=result['values'][-1],digest=digest(result),
                      count=result['projection_count'],events=len(p[0]))
    require(cases==saved,'input changed')
    require(e.evaluate(*cases['two'])['values']==[5755256177,4509715661,Q] and
            out['negative']['root']==-5755256177,'two events')
    require(out['unit']['root']==7*Q//4 and out['clipped']['count']==2 and
            out['high']['count']==out['low']['count']==2,'clipping')
    require(out['exact_max']['count']==out['exact_min']['count']==0,'boundary equality')
    return out


def make(rng,n,domain):
    low,high=domain
    events=[]
    for j in range(n):
        instant=rng.choice((rng.randint(low,high),low,high)) if j%9==0 else rng.randint(low,high)
        d=rng.choice((0,H,Q,H-1,H+1,Q-1)) if j%5==0 else rng.randint(0,Q)
        events.append((instant,d))
    return (events,rng.randint(low,high),low,high)


def stress(e,wide):
    rng=Random(SEED+1)
    records=[]
    choices=(1,2,3,7,16,31,127,256,511,512)
    endpoints=((LOW,HIGH),(-27,28),(-Q,5*Q),(-16,-3),(7,93),(-1,1))
    for i in range(300):
        records.append(make(rng,choices[i%len(choices)],endpoints[i%len(endpoints)]))
    records.extend([make(rng,512,(LOW,HIGH)) for _ in range(128)])
    t=process_time_ns()
    results=e.batch(records)
    initial=process_time_ns()-t
    require(len(records)==len(results),'batch size')
    for path,item in zip(records,results):
        validate(wide,path,item)
    pc=sum(item['projection_count'] for item in results)
    steps=sum(len(p[0]) for p in records)
    half=sum(abs(v)==H for r in results for v in r['rounding_residuals'])
    bits=digest(results)
    subset=records[-96:]
    wire=b''.join(_encode(p) for p in subset)
    size=HEAD+sum(OH+EVENT*len(p[0]) for p in subset)
    require(len(wire)<=MAX and size<=MAX,'timing panel')
    expected=results[-96:]
    raw=e._run(wire,size,0)
    runs={'native':[],'wrapper':[],'fraction':[]}
    for repeat in range(4):
        for method in (list(runs) if not repeat%2 else list(runs)[::-1]):
            t=process_time_ns()
            if method=='native':
                output=e._run(wire,size,0)
            elif method=='wrapper':
                output=e.batch(subset)
            else:
                output=[values(p) for p in subset]
            elapsed=process_time_ns()-t
            require(output==(raw if method=='native' else expected),'timing readback')
            if repeat:
                runs[method].append(elapsed)
    return dict(paths=len(records),steps=steps,projections=pc,ties=half,digest=bits),dict(
        initial=initial,rows=len(subset),steps=len(subset)*512,
        runs={k:dict(ns=median(v),samples=v) for k,v in runs.items()})


def pair_cases(e):
    cases=path_list()
    check={
        'extreme':(cases['low'],cases['high']),
        'different_lengths':(cases['zero'],cases['two']),
        'unchanged':(cases['alternate'],cases['alternate']),
        'interaction':(([(0,0)],Q,-4*Q,4*Q), ([(0,Q)],2*Q,-4*Q,4*Q)),
        'hidden_by_projection':(([(0,Q),(Q,Q)],Q//2,0,Q), ([(0,Q),(Q,Q)],Q,0,Q)),
        'rounding':(([(0,H)],1,-8,8), ([(0,H)],3,-8,8)),
        'different_bounds':(cases['two'],cases['clipped'])
    }
    rng=Random(SEED+2)
    for j in range(80):
        n=(1,2,3,8,27,57,130,512)[j%8]
        pair=[]
        for _ in range(2):
            events=[(rng.randint(-Q,Q),rng.randint(1,Q)) for _ in range(n)]
            pair.append((events,rng.randint(-Q,Q),-Q,Q))
        check['random'+str(j)]=pair
    compact={}
    proofs=[]
    for key,(p,q) in check.items():
        result=e.compare(p,q)
        before,after=values(p),values(q)
        gap=after['root']-before['root']
        require(result['before']==before and result['after']==after and result['delta']==gap and
                result['sign']==(gap>0)-(gap<0),'native comparison')
        require(e.compare(q,p)['delta']==-gap,'reversed comparison')
        if len(p[0])!=len(q[0]):
            require(result['value_deltas'] is None and not result['same_horizon'],'uneven rows')
            continue
        require(result['value_deltas']==[b-a for a,b in zip(before['values'],after['values'])],
                'all differences')
        parts={}
        for ref in ('before','after'):
            amounts=e.explain(p,q,ref)
            require(amounts==decomposition(p,q,ref) and sum(amounts.values())==gap,
                    'rational identity')
            parts[ref]={k:[hex(v.numerator),hex(v.denominator)] for k,v in amounts.items()}
        proofs.append((gap,parts))
        if not key.startswith('random'):
            compact[key]=dict(delta=gap,terms=parts)
    require(compact['extreme']['delta']==2**64-1,'wide delta')
    require(compact['hidden_by_projection']['delta']==0,'clipped change')
    return dict(comparisons=len(check),identities=2*len(proofs),digest=digest(proofs),examples=compact)



def negative(e,wide):
    path=([(1,H)],1,-1,1)
    frames=[
        ([],0,-2,2), ([(1,H)]*(CAP+1),1,-2,2), ([(0,Q)],1,1,1),
        ([(0,Q)],1,1,0), ([(0,Q)],-2,-1,1), ([(0,Q)],2,-1,1),
        ([(LOW,Q)],0,-1,1), ([(HIGH,Q)],0,-1,1), ([(0,-1)],0,-1,1),
        ([(0,Q+1)],0,-1,1), ([(0,LOW)],0,-1,1), ([(0,HIGH)],0,-1,1),
        ([(HIGH,Q+1)],0,-1,1), ([(0,Q),(0,-1),(2,H)],0,-1,1),
        ([(2,Q),(0,-1)],0,-1,1), ([(0,-1)],2,-1,1)]
    refused=[]
    full=HEAD+OH+EVENT
    def raw(data,size,mode=0):
        buf=C.create_string_buffer(size)
        return e._call(data,len(data),mode,buf,size)
    for p in frames:
        expected=-wide.path(p)[0]
        require(expected>0,'invalid fixture')
        require(raw(_encode(p),HEAD+OH+len(p[0])*EVENT)==expected,'domain')
        try:
            e.batch((path,p))
        except Refused as err:
            require(err.status==expected and err.abi==0,'bad frame refusal')
        else:
            raise AssertionError('domain accepted')
        refused.append(expected)

    g=_encode(path)
    malformed={}
    def check(name,code,*args):
        rc=raw(*args)
        require(rc==code,(name,code,rc))
        malformed[name]=rc
    check('mode',4,g,full,2)
    check('header',4,g[:27],full)
    check('event',4,g[:-1],full)
    check('trailing',4,g+b'l',full)
    check('short',4,g,full-1)
    check('long',4,g,full+1)
    check('count',4,pack('<I',2)+g[4:],full)
    check('large_count',3,pack('<I',0xffffffff)+g[4:],full)
    check('one_pair',6,g,full,1)
    check('three_pair',6,g*3,HEAD+3*(OH+EVENT),1)
    check('bad_second',2,g+_encode(frames[8]),HEAD+2*(OH+EVENT),1)
    check('large',1<<32,bytes(MAX+1),full)
    check('output_extent',1<<32,g,MAX+1)
    both=C.create_string_buffer(full)
    both[:len(g)]=g
    rc=e._call(both,len(g),0,both,full)
    require(rc==4<<32,('alias',rc))
    malformed['alias']=rc
    for i,(data,size) in enumerate(((g[:15],9),(g[:16],8),(g[:16],10),(g[:17],9))):
        buf=C.create_string_buffer(size)
        rc=e._product(data,len(data),buf,size)
        require(rc==1,'product framing')
        malformed['product'+str(i)]=rc

    calls=[lambda:e.products([]),lambda:e.batch([]),lambda:e.batch([{}]),
           lambda:e.batch([dict(events=[(0,0)],terminal=0,lower=-1,upper=1,root=1)]),
           lambda:e.batch([path+(1,)]),lambda:e.explain(path,path,'other'),
           lambda:e.explain(path,path_list()['two']),lambda:e.products([(1,)]),
           lambda:e.products([(1,2,3)])]
    for v in [LOW-1,HIGH+1,1.,True,None,'1']:
        calls.extend([lambda v=v:e.products([(v,1)]),lambda v=v:e.evaluate([(0,0)],v,-2,2)])
    for fn in calls:
        try:
            fn()
        except (TypeError,ValueError):
            continue
        raise AssertionError('bad host input accepted')
    try:
        e.mul(LOW,-Q)
    except OverflowError:
        pass
    else:
        raise AssertionError('signed overflow accepted')
    return dict(domain_codes=refused,malformed=malformed,host=len(calls),mul_overflow=True)


def run(folder):
    e=Engine(folder)
    wide=Wide()
    facts=dict(fixed=fixed(e,wide),negative=negative(e,wide),products=multiplications(e,wide),
               pairs=pair_cases(e))
    facts['stress'],times=stress(e,wide)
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
    z=result['facts']
    print(result['semantic'],z['products'],z['stress'],z['negative'],
          {k:v for k,v in z['pairs'].items() if k!='examples'},result['timings'])
