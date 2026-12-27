"""Exact rank-one counterexamples for a two-stage binary32 execution model."""
from adapter import Gauge,oracle,require,ROOT,sha
from array import array
from fractions import Fraction as F
from pathlib import Path
import json,argparse


def pow2(k):
    return F(2)**k


def round32(u):
    if not u:
        return F(0)
    if u<0:
        return -round32(-u)
    exponent=u.numerator.bit_length()-u.denominator.bit_length()
    if pow2(exponent)>u:
        exponent-=1
    quantum=pow2(max(-149,exponent-23))
    v=round(u/quantum)*quantum
    if v>=pow2(128):
        raise OverflowError
    return v


def vector(buf):
    return [F(oracle.real(w)) for w in array('I',buf)]


def words(values):
    return b''.join(oracle.VALUE.pack(float(x)) for x in values)


def stage(a,b,x):
    require(len(a)==len(x) and len(b)==1,'single output')
    v=F(0)
    trace=[]
    for p,t in zip(a,x):
        exact=p*t
        prod=round32(exact)
        trace.extend([exact,v+prod])
        v=round32(v+prod)
    return v,round32(b[0]*v),trace


def test(g,a,b,x):
    data=(words(a),words(b))
    res=g.balance(*data,1)
    aa,bb=vector(res.a),vector(res.b)
    k=res.k[0]
    require([q*b[0] for q in a]==[q*bb[0] for q in aa],'outer product')
    u,v,old=stage(a,b,x)
    w,z,new=stage(aa,bb,x)
    normal=lambda h:h==0 or pow2(-126)<=abs(h)<=(2-pow2(-23))*pow2(127)
    sufficient=all(map(normal,old+new))
    if sufficient:
        require(new==[h*pow2(k) for h in old] and w==u*pow2(k) and v==z,'safe range')
    require(g.restore(*data,1,res)==data,'execution revert')
    return dict(k=k,sufficient=sufficient,old_mid=str(u),new_mid=str(w),old_output=str(v),
                new_output=str(z),equal=v==z,outer_equal=True,restored=True)


def run(g):
    cases={
        'ordinary':([F(1),F(2)],[F(8)],[F(1),F(-1,4)]),
        'lost_before':([pow2(-126)],[pow2(126)],[pow2(-24)]),
        'lost_after':([pow2(126),F(1)],[pow2(40)],[F(0),pow2(-108)]),
        'exact_subnormal':([pow2(-126)],[pow2(126)],[pow2(-23)])}
    results={name:test(g,*args) for name,args in cases.items()}
    require([r['equal'] for r in results.values()]==[True,False,False,True],'boundary')
    return dict(results=results,program=g.meta['program'],source=sha(Path(__file__).read_bytes()))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--lib',default=ROOT,type=Path)
    p.add_argument('--check',action='store_true')
    a=p.parse_args()
    raw=json.dumps(run(Gauge(a.lib)),indent=2,sort_keys=True)+'\n'
    target=ROOT/'behavior.json'
    if a.check:
        require(raw==target.read_text(),'behavior repeat')
    else:
        with target.open('x') as stream:
            stream.write(raw)
    print(raw)
