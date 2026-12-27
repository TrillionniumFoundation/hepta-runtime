"""Fixed synthetic qualification, including a floating comparison counterexample."""
from pathlib import Path
from radius import Radius,HERE,DEN,N,require,sha
from math import isqrt,ldexp
import json,time,sys,struct,random,argparse


def words(seq):
    return b''.join(struct.pack('<H',v) for v in seq)


def floats(seq):
    return b''.join(struct.pack('<f',v) for v in seq)


def exact(raw,kind):
    if kind=='H':
        return [((w&127)+128*int((w>>7)&255!=0))*(1-2*(w>>15))<<max(0,((w>>7)&255)-1)
                for w, in struct.iter_unpack('<H',raw)]
    return [int(ldexp(v,149)) for v, in struct.iter_unpack('<f',raw)]


def norms(b,c):
    u,v=exact(b,'H'),exact(c,'H')
    return sum(x*x for x in u),sum((x-y)**2 for x,y in zip(u,v,strict=True))


def bf16(z):
    f=struct.unpack('<I',struct.pack('<f',z))[0]
    top,low=divmod(f,65536)
    return top+int(low>32768 or low==32768 and top%2)


def project(b,d,k):
    x=(struct.unpack('<f',b'\0\0'+b[i:i+2])[0] for i in range(0,len(b),2))
    step=(v[0] for v in struct.iter_unpack('<f',d))
    return words(bf16(a+v*(k/DEN)) for a,v in zip(x,step,strict=True))


def oracle(b,d,radius,repeats=1):
    # Arbitrary precision dyadic reference. A repeated block has the same
    # relative limit, but absolute radius depends on the entire matrix.
    t=repeats*sum(w*w for w in exact(d,'f'))
    parent=repeats*norms(b,b)[0]
    p,q=radius.as_integer_ratio()
    limit=min(DEN,isqrt((p**2<<338)//(q*q*t)),isqrt((parent<<72)//(2500*t)))
    lo,hi=0,limit+1
    while hi>lo+1:
        k=lo+(hi-lo+1)//2
        if k==hi:
            k-=1
        s=repeats*norms(b,project(b,d,k))[1]
        if s*2500>parent:
            hi=k
        else:
            lo=k
    final=project(b,d,lo)
    following=project(b,d,lo+1) if lo<limit else None
    return final,following,dict(numerator=lo,ceiling=limit,base_squared=parent,
        raw_squared=t,delta_squared=repeats*norms(b,final)[1],
        following_squared=repeats*norms(b,following)[1] if following is not None else None)


def fixture():
    rng=random.Random(427235)
    # Random signs and exponent spread, oriented along or against the base.
    a=words((rng.randrange(2)<<15)|(rng.randrange(116,129)<<7)|rng.randrange(128) for _ in range(256))
    vec=floats(ldexp(i,-133)*rng.uniform(-.058,.058) for i in exact(a,'H'))
    return a,vec,100.0


def rejected(callback,*args):
    try:
        callback(*args)
    except (ValueError,TypeError,OverflowError):
        return 1
    raise AssertionError('accepted invalid input')


def counterexample(make):
    b=words((bf16(50.),0))
    d=floats((1.,ldexp(9/16,-133)))
    nominal=words((bf16(51.),0))
    outside=words((bf16(51.),1))
    g=make(2)
    record=g.check(b,nominal,outside)
    base=record['base_squared']
    require(record['within'] and not record['following_within'] and
            2500*record['delta_squared']==base and 2500*record['following_squared']==base+2500,
            'one-ulp excess')
    require(float(record['following_squared'])==float(record['delta_squared']),'binary64 tie')
    c,x,info=g.solve(b,d,1.)
    ref,adj,meta=oracle(b,d,1.)
    expected=(32768*2+1)*DEN//(2*36864)
    require(info['numerator']==expected and info['ceiling']==DEN-1,'exact cutoff')
    require(c==ref==nominal and x==adj==outside and all(info[k]==v for k,v in meta.items()),
            'counterexample projection')
    for k in (expected,expected+1,DEN-1):
        require(project(b,d,k)==(c if k==expected else x),'projected neighbor')
    return dict(k=expected,float_last=DEN-1,extra_grid_points=DEN-1-expected,**meta)


def controls(make):
    g=make(2)
    b=words([0x3f80,0x8000])
    d=floats([1.,0.])
    c,x,info=g.solve(b,d,1.)
    k=info['numerator']
    require(k==20480 and x is not None,'tie at 1+5/256')
    tests=0
    for bad in [0x7f80,0xff80,0x7fc0,0xffff]:
        z=words([0,bad])
        tests+=rejected(g.check,z,c)
        tests+=rejected(g.check,b,z)
        tests+=rejected(g.check,b,c,z)
    for bad in [float('inf'),float('-inf'),float('nan')]:
        tests+=rejected(g.solve,b,floats([0.,bad]),1.)
        tests+=rejected(g.solve,b,d,bad)
    for bad in [0.,-0.,-1.]:
        tests+=rejected(g.solve,b,d,bad)
    for wrong in [b'',b'xyz',b+b+b]:
        tests+=rejected(g.check,wrong,b)
        tests+=rejected(g.solve,b,wrong,1.)
    tests+=rejected(g.solve,bytes(4),d,1.)
    tests+=rejected(g.solve,b,bytes(8),1.)
    tests+=rejected(g.verify,b,d,1.,k,c,None)
    tests+=rejected(g.verify,b,d,1.,k,c,c)
    tests+=rejected(g.verify,b,d,1.,k,x,c)
    # Flip only the sign of an exact zero. Norms unchanged, words differ.
    bad=c[:2]+words([0x8000])
    require(g.check(b,bad)['delta_squared']==info['delta_squared'],'signed zero')
    tests+=rejected(g.verify,b,d,1.,k,bad,x)
    tests+=rejected(g.verify,b,d,1.,k,c,x[:2]+words([0x8000]))
    tests+=rejected(g.verify,b,d,1.,k-1,c,c)
    tests+=rejected(g.verify,b,d,1.,k+1,x,x)
    tests+=rejected(g.solve,words([0x7f7f,0]),floats([2.**127,0]),1e100)
    for radius,kmax in [(2.**-16,16),(2.**-100,0)]:
        cc,xx,ii=g.solve(b,d,radius)
        require(ii['numerator']==ii['ceiling']==kmax and not ii['productive'] and xx is None,'degenerate')
        g.verify(b,d,radius,kmax,cc,xx)
    cc,xx,ii=g.solve(b,floats([0.01,0]),1e300)
    require(ii['numerator']==DEN and ii['productive'] and xx is None,'grid cap')
    tests+=rejected(g.verify,b,floats([0.01,0]),1e300,DEN,cc,cc)
    return dict(rejections=tests,zero_dose_and_zero_effect=2,grid_cap=1)


def small(make):
    rng=random.Random(91131)
    tests=0
    for j in range(96):
        n=1+rng.randrange(95)
        g=make(n)
        b=words(rng.choice([0,0x8000,0x7f7f,0xff7f,1,32769,0x3f80,rng.randrange(32640)]) for _ in range(n))
        if not any(exact(b,'H')):
            b=words([1])+b[2:]
        v=words(rng.randrange(32640)|(rng.randrange(2)<<15) for _ in range(n))
        p,s=norms(b,v)
        info=g.check(b,v)
        require((p,s,s*2500<=p)==(info['base_squared'],info['delta_squared'],info['within']),'norms')
        # Both polarities of FP32 normals and subnormals. A tiny absolute cap
        # avoids projecting the largest BF16 word to infinity in this test.
        bits=[rng.choice([1,0x80000001,0x7f7fffff,0xff7fffff,
                           rng.randrange(1,0x7f800000)]) for _ in range(n)]
        d=struct.pack('<'+'I'*n,*bits)
        raw=g.solve(b,d,1e-30)[2]
        require(raw['raw_squared']==sum(x*x for x in exact(d,'f')),'FP32 norm')
        tests+=1
    for j in range(32):
        n=4+rng.randrange(93)
        g=make(n)
        b=words(bf16(rng.uniform(-1,1)) for _ in range(n))
        d=floats(rng.uniform(-0.08,0.08) for _ in range(n))
        radius=rng.choice([0.01,0.1,1.,10.])
        c,x,info=g.solve(b,d,radius)
        ref,adj,meta=oracle(b,d,radius)
        require(c==ref and x==adj and all(info[k]==v for k,v in meta.items()),'random endpoint')
        g.verify(b,d,radius,info['numerator'],c,x)
        tests+=1
    return tests


def full(make):
    g=make()
    a,v,r=fixture()
    repeats=N//256
    ref,adj,values=oracle(a,v,r,repeats)
    base=a*repeats
    direction=v*repeats
    start=time.perf_counter_ns()
    c,x,info=g.solve(base,direction,r)
    solve=time.perf_counter_ns()
    report=g.check(base,c,x)
    read=time.perf_counter_ns()
    cert=g.verify(base,direction,r,info['numerator'],c,x)
    verify=time.perf_counter_ns()
    require(c==ref*repeats and x==(adj*repeats if adj else None),'matrix mismatch')
    require(report['within'] and not report['proven_maximal'] and cert['proven_maximal'],'decision')
    require(all(info[k]==cert[k]==w for k,w in values.items()),'exact comparison')
    # Full-range accumulation stress. Check a pair that differs by all bits
    # except exponent and mantissa. Distances reach the BF16 range limit.
    p=words([0x7f7f])*N
    q=words([0xff7f])*N
    extreme=g.check(p,q)
    unit=255<<253
    require(extreme['base_squared']==unit**2*N and extreme['delta_squared']==4*unit**2*N,'extreme')
    return dict(info=info,ns=dict(solve=solve-start,read=read-solve,verify=verify-read),
                extrema=extreme['delta_squared'])


def run(make):
    record=dict(controls=controls(make),small=small(make),boundary=counterexample(make),full=full(make))
    record['exercise']=sha(Path(__file__).read_bytes())
    return record


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--out',type=Path)
    p.add_argument('--translated',action='store_true')
    p.add_argument('--folder',type=Path,default=HERE)
    a=p.parse_args()
    if a.translated:
        from portable import fixture as local
        with local() as make:
            item=run(make)
    else:
        item=run(lambda words=N:Radius(a.folder,words))
    if a.out:
        with a.out.open('x') as stream:
            json.dump(item,stream,indent=2,sort_keys=True)
            stream.write('\n')
    print(json.dumps(dict(controls=item['controls'],small=item['small'],mode=item['full']['info']['origin']['mode'],
                    elapsed=item['full']['ns'],boundary=item['boundary']['k'],
                    numerator=item['full']['info']['numerator'],ceiling=item['full']['info']['ceiling'])))


if __name__=='__main__':
    main()
