"""Standalone deterministic synthetic study. No model parameters or datasets."""
from fractions import Fraction as F
from pathlib import Path
from statistics import median
from struct import pack
import argparse,json,math,random,time
from action import Engine,S,D,OUT,ROOT,LIMIT,OBS,ROW,W,_encode,C,sha
from rational import ORDERS,audit,check,constants,observed,readback

SEED=36179923
FILES=('emit.py','action.hia','action.py','build.py','sources.json','PROTOCOL.zh.md',
       'rational.py','study.py')


def digest(value):
    return sha(json.dumps(value,sort_keys=True,separators=(',',':')).encode())


def probe(e,w,x,m,t,b=None):
    if b is None:
        b=[0.]*4
    result,rows=e.evaluate(w,x,m,t,b)
    refs=[audit(w,h,b,row) for h,row in zip(x,rows)]
    different=[set() for _ in x]
    for order in ORDERS:
        values=[readback(w,h,b,order) for h in x]
        for choices,row,v in zip(different,rows,values):
            choices.add(observed(row,v))
        rep=e.certify(w,x,m,t,b,observed=values)
        check(rep['observed'] and rep['output_sha256']==result['output_sha256'],'native observation')
    return dict(**result,max_analytic_error=max(v[0] for v in refs),
                max_width=max(v[1] for v in refs),order_changes=sum(len(d)>1 for d in different)),rows


def zeros():
    return [[0.]*D for _ in range(4)]


def fixed(e):
    data={}
    w=zeros()
    x=[0.]*D
    combinations=[(mask,target) for mask in range(1,64) for target in range(6) if mask>>target&1]
    masks,targets=map(list,zip(*combinations))
    for name,b in [('legal',[.55,-.3,.37,.8]),('ties',[0.]*4)]:
        data[name],rows=probe(e,w,[x]*len(masks),masks,targets,b)
    check(data['legal']['certified']==63 and data['legal']['disproved']==129,'all targets')
    check(data['ties']['certified']==6 and data['ties']['ambiguous']==186,'no tie breaking')
    w[0][:4]=[1024.,2.**-45,-1024.,-2.**-46]
    data['reversal'],rows=probe(e,w,[[1.]*D],[3],[1])
    a,b,c,d=w[0][:4]
    check(((a+b)+c)+d==-2.**-46 and ((a+c)+b)+d==2.**-46 and
          rows[0]['status']=='ambiguous','order-dependent winner')
    # Large absolute sum with exact cancellation. The final product decides.
    pairs=[1024.,-1024.]*24
    w=[pairs+[a] for a in (1.,-1.,0.,4.)]
    d=2.**-25
    panel=[(d,3,1),(d,3,0),(-d,3,1),(-d,3,0),(d,33,5),(d,33,0),
           (-d,17,4),(-d,17,0),(d,34,5),(d,34,1)]
    x=[[4.]*48+[v] for v,_,_ in panel]
    data['narrow'],rows=probe(e,w,x,[m for _,m,_ in panel],[t for _,_,t in panel])
    check([r['status'] for r in rows]==['certified','disproved','disproved','certified',
            'certified','disproved','certified','disproved','certified','disproved'],'narrow gap')
    data['narrow']['lower_bounds']=[r['gap_units'] for r in rows]
    w=[[1024.]*D,[-1024.]*D,[1024.]*D,[-1024.]*D]
    x=[[4.]*D,[-4.]*D]
    data['extreme'],_=probe(e,w,x,[7,7],[1,2],[1024.,-1024.,1024.,-1024.])
    check(data['extreme']['max_width']==constants()['maximum_action_width'],'maximum width')
    # The fourth output sweeps 0, subnormals, internal and external clipping thresholds.
    w=zeros()
    w[3][-1]=256.
    points=[0.,-0.,5e-324,-5e-324,2.**-1022,2.**-44,2.**-26]
    for z in (1.,8.,32.,700.,1024.):
        points.extend([math.nextafter(z,0.)/256.,z/256.])
        if z<1024.:
            points.append(math.nextafter(z,math.inf)/256.)
    points+=[-z for z in points]
    x=[[0.]*48+[v] for v in points]
    data['nonlinear'],_=probe(e,w,x,[49]*len(x),[5]*len(x))
    return data


def random_data(e):
    rng=random.Random(SEED)
    out={}
    def floatval(mode,bound):
        if mode=='normal':
            return rng.uniform(-1.,1.)
        if mode=='wide':
            return rng.uniform(-bound,bound)
        if mode=='mixed':
            return math.ldexp(rng.uniform(-bound,bound),rng.choice((0,-5,-20,-44,-60,-125,-900,-1025,-1075)))
        return rng.choice((0.,bound,-bound,5e-324,-5e-324,math.nextafter(bound,0.)))
    for mode in ('normal','wide','mixed','edges'):
        w=[[floatval(mode,1024.) for _ in range(D)] for _ in range(4)]
        b=[floatval(mode,1024.) for _ in range(4)]
        x=[[floatval(mode,4.) for _ in range(D)] for _ in range(80)]
        m=[rng.randrange(1,64) for _ in x]
        t=[rng.choice([i for i in range(6) if mask>>i&1]) for mask in m]
        out[mode],_=probe(e,w,x,m,t,b)
    return out


def negative(e):
    w=zeros()
    x=[[0.]*D]*2
    m=[3,3]
    t=[1,0]
    inputs=w,x,m,t
    host=0
    def bad(*args,**kw):
        nonlocal host
        try:
            e.evaluate(*args,**kw)
        except (TypeError,ValueError):
            host+=1
        else:
            raise AssertionError('accepted invalid inputs')
    for q in (True,1,1.+0j,'0'):
        bad(w,[[q]+[0.]*48,x[0]],m,t)
    for val in (None,True,1.,-1,256):
        bad(w,x,m,[1,val])
    for args in ((w[:-1],x,m,t),(w,x[:-1],m,t),(w,x,m,t[:-1]),(w,x,m,[]),(w,[],[],[]),
                 (bytes(W),x,m,t),(w,x,m,t,[0.]*3)):
        bad(*args)
    bad(*inputs,observed=bytes(79))
    bad(*inputs,expected_input='f'*64)
    a,y,z,n,_=_encode(*inputs,observed=[[0.]*5]*2)
    out=C.create_string_buffer(n*OUT)
    count=0
    def reject(code,*,weights=a,rows=y,obs=z,num=n,sz=n*OUT):
        nonlocal count
        rc=e._call(weights,len(weights),rows,len(rows),obs,len(obs),num,out,sz)
        check(rc==code,('native rejection',code,rc))
        count+=1
    def edit(s,j,body):
        return s[:j]+body+s[j+len(body):]
    reject(1,num=0)
    reject(1,num=LIMIT+1)
    reject(2,weights=a[:-1])
    reject(2,rows=y+b'x')
    reject(2,obs=z[:-1])
    reject(2,sz=n*OUT-1)
    reject(1<<32,rows=bytes((1<<20)+1))
    for raw in (bytes([0,0]),bytes([64,1]),bytes([1,1]),bytes([63,6]),bytes([1,255])):
        reject(3,rows=y[:-2]+raw)
    for v in (-1.,math.nan,math.nextafter(1.,0.)):
        reject(3,rows=edit(y,2*ROW-10,pack('<d',v)))
    for sign in (-1,1):
        for v in (math.nan,math.inf,math.nextafter(1024.,math.inf)):
            reject(3,weights=edit(a,W-8,pack('<d',v*sign)))
            reject(3,weights=edit(a,W-16,pack('<d',v*sign)))
        for v in (math.nan,math.inf,math.nextafter(4.,math.inf)):
            reject(3,rows=edit(y,2*ROW-18,pack('<d',v*sign)))
        for v in (math.nan,math.inf,2.**18,1.):
            reject(4,obs=edit(z,72,pack('<d',v*sign)))
        for j in range(5):
            edge=(53 if j<4 else 528)/S
            sample=[0.]*5
            sample[j]=sign*edge
            check(e.certify(*inputs,observed=[sample,sample])['observed'],'closed endpoint')
            over=math.nextafter(edge,math.inf)
            reject(4,obs=edit(z,40+8*j,pack('<d',sign*over)))
    wrong=bytes(LIMIT)+bytes([6])
    bad(w,[x[0]]*(LIMIT+1),bytes([1])*(LIMIT+1),wrong)
    return dict(host=host,native=count,closed=10)


def stress(e):
    # Probe 4097 distinct positive/negative logits; this also tests batch boundaries.
    w=zeros()
    w[-1][0]=8.
    xs=[[i/512.]+[0.]*48 for i in range(-2048,2049)]
    s,r=e.evaluate(w,xs,bytes([49])*len(xs),[4 if x[0]<0 else 5 for x in xs])
    check(s['certified']==4096 and s['ambiguous']==1 and s['first_failure']==2048,'batch index')
    # Independently enclose each endpoint. Retain only maxima and hashes.
    worst=0
    for row in r:
        lo,hi=row['actions'][5]
        for v,h in zip(row['affine'][3],(lo+512,hi-512)):
            from rational import reference
            a,b=reference(v)
            worst=max(worst,math.ceil(max(abs(a-h),abs(b-h))))
    check(worst<=384,'grid')
    return dict(**s,max_analytic_error=worst)


def benchmark(e):
    rng=random.Random(SEED+1)
    w=[[rng.uniform(-1.,1.) for _ in range(D)] for _ in range(4)]
    x=[[rng.uniform(-1.,1.) for _ in range(D)] for _ in range(1536)]
    obs=[readback(w,h,[0.]*4,'left') for h in x]
    masks=[63]*len(x)
    targets=[]
    for a,b,c,_,v in obs:
        arr=[0.,a,b,c,-v,v]
        targets.append(max(range(6),key=arr.__getitem__))
    raw=_encode(w,x,masks,targets,observed=obs)
    summary=e.certify(w,x,masks,targets)
    check(summary['complete'],'independent winner')
    times={'native':[],'wrapper':[]}
    for i in range(4):
        for name in (list(times) if i%2 else list(times)[::-1]):
            start=time.process_time_ns()
            if name=='native':
                result=e._run(*raw[:4])
            else:
                result=e.certify(w,x,masks,targets,observed=obs)
            elapsed=time.process_time_ns()-start
            check((sha(result) if name=='native' else result['output_sha256'])==summary['output_sha256'],
                  'benchmark agreement')
            if i:
                times[name].append(elapsed)
    return summary,{k:dict(ns=median(v),samples=v) for k,v in times.items()}


def run(folder):
    e=Engine(folder)
    facts=dict(constants=constants(),fixed=fixed(e),random=random_data(e),rejections=negative(e))
    facts['benchmark'],timings=benchmark(e)
    facts['stress']=stress(e)
    return dict(facts=facts,semantic=digest(facts),timings=timings,binary=e.receipt['binary'],
                pins={name:sha((ROOT/name).read_bytes()) for name in FILES})


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--lib',type=Path,default=ROOT)
    p.add_argument('--out',type=Path)
    p.add_argument('--compare',type=Path)
    a=p.parse_args()
    result=run(a.lib)
    if a.compare:
        ref=json.loads(a.compare.read_bytes())
        check(ref['pins']==result['pins'] and ref['semantic']==result['semantic']==digest(ref['facts']),
              'semantic repeat')
    if a.out:
        with a.out.open('x') as f:
            f.write(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(result['semantic'],result['facts']['rejections'],result['facts']['stress'])
    print({n:{k:v['ns'] for k,v in cost.items()} for n,cost in [('timing',result['timings'])]})
