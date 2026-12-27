"""Self-contained ABI test (guard.py and guard.hia only). Public inputs."""
from hashlib import sha256
from pathlib import Path
import json
import random
import tempfile
import sys
import guard as g

def validate(ops):
    rng=random.Random(840619)
    transcript=[]
    def checked(fn,expected,*args):
        value=getattr(ops,fn)(*args)
        if value!=expected:
            raise ArithmeticError((fn,value,expected))
        transcript.append(value)
    for edge in [1,g.G-1,g.G//2]:
        for bound in [0,17,g.Q//512]:
            for side in g.SIGNS:
                checked('edge',max(0,min(g.Q,16*edge+side*bound)),edge,bound,side)
    for sign in g.SIGNS:
        for z in [0,1,g.S-1,g.S,g.S+1,7*g.UNIT1]:
            for k in [0,1,g.S//3,g.S-1,g.S]:
                for c in [1,33]:
                    for sign_z in g.SIGNS:
                        x=sign_z*z
                        lo,hi=k//2,k
                        v=x*(hi if x*sign>=0 else lo)
                        y=c*g.UNIT1
                        val=(v+(g.S-1 if sign==1 else 0))//g.S+(y+(38 if sign==1 else 0))//39
                        checked('scale',max(0,min(g.UNIT1,val)),x,c,lo,hi,sign)
    for _ in range(48):
        n=sorted([0]+[rng.randint(0,g.D) for _ in range(6)]+[g.D])
        n=[b-a for a,b in zip(n,n[1:])]
        tv=rng.randint(0,7*g.K)
        e=[rng.randint(0,g.Q) for i in g.I]
        z=g.K*sum(a*b for a,b in zip(n,e))
        for sign in g.SIGNS:
            y=z+sign*tv*(max(e)-min(e))
            checked('box',max(0,min(y,g.UNIT0)),*n,*e,tv,sign)
    x=[-g.L,g.L]+[0]*5
    m=[-3*g.Q,3*g.Q]+[3*g.Q]*5
    for sign in g.SIGNS:
        checked('center',6*g.UNIT1+sign*g.MAX_EPS,*x,*m,g.MAX_EPS,sign)
    for extra in (0,1):
        z=g.MAX_RADIUS*(4096+extra*g.TRAIN)+2*g.ROOT2*(1+32*extra)
        checked('radius',z,g.MAX_RADIUS,4096,extra,g.ROOT2)
    for unit in (g.UNIT0,g.UNIT1):
        for j in g.I:
            a=[0]*7
            b=[unit-1]*7
            a[j]=unit
            b[j]=unit
            checked('winner',j,*a,*b,unit)
            a[j]-=1
            checked('winner',-1,*a,*b,unit)
    for fn,args in [('edge',[0,2,1]),('box',[0]*16),('radius',[0,-1,0,0]),
                    ('center',[g.L]*7+m+[0,1]),('scale',[1,33,8,7,1]),
                    ('winner',[1]*7+[0]*7+[g.UNIT0])]:
        checked(fn,g.BAD,*args)
    return dict(sha256=sha256(g.pack(transcript)).hexdigest(),checks=len(transcript))

def local():
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'wb_native'))
    from interpreter import parse
    return parse(Path(__file__).with_name('guard.hia').read_bytes())

if __name__=='__main__':
    if '--native' in sys.argv:
        with tempfile.TemporaryDirectory() as temp:
            ops,proof=g.compile_kernel(temp)
            print(json.dumps(dict(compiler=proof,probe=validate(ops)),sort_keys=True))
    else:
        print(json.dumps(validate(local()),sort_keys=True))
