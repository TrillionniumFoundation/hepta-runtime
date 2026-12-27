"""Typed PMF encoding and scalar HIA loop coordinator. No native code in the planner."""
from fractions import Fraction as F
from collections import Counter
from pathlib import Path
from hashlib import sha256
from emit import BASE,MAX,BAD,R,P,S,RADII,ABI,generate
import sys,os,json,ctypes,platform

HERE=Path(__file__).resolve().parent
PIN='cabf165a64adc32495292e4c52ce39407950dd830d9c66e6f8896d2b6737735d'
PLANS='7627e3f0df3dc250f7fc1e906c8cda2111b8778568a9778e614177efe53bc07a'


def sha(x):
    return sha256(x).hexdigest()


def pack(x):
    return json.dumps(x,separators=(',',':'),allow_nan=False,sort_keys=True).encode()


def require(x,msg):
    if not x:
        raise ValueError(msg)


def valid(x):
    if x==BAD:
        raise ValueError('HIA rejected data')
    return x


def encode(dist):
    require(1<=len(dist)<=MAX,'support')
    rows=[]
    fractions=[]
    for (r,n),m in dist:
        require(type(r) is F and -2<=r<=2 and type(n) is int and 1<=n<=7,'atom')
        require(type(m) is F and 0<m<=1,'probability')
        q,t=divmod(m.numerator*P,m.denominator)
        rows.append([round(r*R),n,q])
        fractions.append(F(t,m.denominator))
    require(sum(m for x,m in dist)==1 and len({x for x,m in dist})==len(dist),'joint distribution')
    need=P-sum(p for r,n,p in rows)
    require(0<=need<len(rows),'rounding')
    for k in sorted(range(len(rows)),key=fractions.__getitem__,reverse=True)[:need]:
        rows[k][2]+=1
    require(sum(k[2] for k in rows)==P,'encoded mass')
    return rows


def compile_hia(folder):
    src=(HERE/'transport.hia').read_bytes()
    require(src==generate(),'source')
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    prog=assemble_program(src)
    dest=folder/'tv.so'
    compile_program_machine(emit_program_machine(prog),program=prog,output=dest,linker='ld',timeout_seconds=90)
    return dict(source=sha(src),program=prog.sha256,binary=sha(dest.read_bytes()),arch=platform.machine())


def native(folder,pin):
    require(pin['arch']==platform.machine()=='x86_64','CPU')
    require(sha((HERE/'transport.hia').read_bytes())==pin['source']==sha(generate()),'program')
    lib=(folder/'tv.so').resolve(strict=True)
    require(sha(lib.read_bytes())==pin['binary'],'image')
    ops=ctypes.CDLL(str(lib))
    for key,size in ABI.items():
        fn=getattr(ops,'tv_'+key)
        fn.argtypes=[ctypes.c_int64]*size
        fn.restype=ctypes.c_int64
        setattr(ops,key,fn)
    return ops


def inputs(ops,dist):
    state=0
    for j,row in enumerate(dist):
        require(len(row)==3 and all(type(v) is int and -(1<<63)<=v<1<<63 for v in row),'i64')
        state=valid(ops.feed(state,j,*row))
    return state


def side_values(ops,dist,sign,cut):
    # The host sorts HIA scores. HIA checks the order and recomputes the
    # minimum perturbed expectation by removing available mass from the top.
    rows=sorted(((valid(ops.score(sign,r,n,cut)),p) for r,n,p in dist),reverse=True)
    bottom=rows[-1][0]
    out=[0,0,0]
    prev=23*R
    used=0
    seen=0
    for val,mass in rows:
        for k,rho in enumerate(RADII):
            out[k]=valid(ops.move(out[k],used,mass,val,prev,bottom,rho))
        prev=val
        used+=mass
        seen+=1
    return [valid(ops.finish(sign,z,used,bottom,prev,seen,len(dist))) for z in out]


def check(ops,old,new,eligible):
    require(type(eligible) is int and eligible in (0,1),'eligibility')
    a,b=len(old),len(new)
    cover=valid(ops.cover(a,b,inputs(ops,old),inputs(ops,new)))
    count=0
    best=[25*S]*3
    for side,dist in enumerate((old,new)):
        for j,(r,n,p) in enumerate(dist):
            cut=valid(ops.knot(a,b,count,side,j,r))
            parent=side_values(ops,old,0,cut)
            child=side_values(ops,new,1,cut)
            for i in range(3):
                best[i]=valid(ops.merge(best[i],parent[i],child[i]))
            count+=1
    mask=valid(ops.verdict(a,b,cover,count,*best,eligible))
    bounds=[[valid(ops.bound(a,b,gain,s)) for s in (-1,1)] for gain in best]
    return dict(mask=mask,gain=best,bounds=bounds,knots=count)
