"""Deterministic public synthetic panel, plus a separately timed larger pair."""
import argparse,ctypes,json,random,time,statistics,sys,platform
from collections import Counter
from array import array
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from contextlib import contextmanager
from adapter import Gauge,Rejected,verify,ROOT,sha,require,oracle,bind,layout,RECORD,W,I
from quick import sample

ONE=0x3f800000
TWO=0x40000000
HI=0x7f7fffff
NEG=0x80000000
SEED=30490188
N=512


def words(seq):
    return array('I',seq).tobytes()


def pack(x):
    return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


@contextmanager
def session(folder,translated):
    if not translated:
        yield Gauge(folder)
    else:
        from portable import test_only
        with test_only() as (root,lib,meta):
            g=Gauge.__new__(Gauge)
            g._start(root,lib,meta,'translated-test-only')
            yield g


def panel(engine):
    h=sha256()
    stats=Counter()
    exps=Counter()
    def check(a,b,r=1,t=False,name=None,expected=None):
        a,b=words(a),words(b)
        try:
            x,y,k=oracle.batch(a,b,r,t)
            truth='pass'
        except ValueError as e:
            truth=str(e)
        try:
            ans=engine.balance(a,b,r,b_transposed=t,check=False)
            require(truth=='pass' and (ans.a,ans.b,list(ans.k))==(x,y,k),'oracle mismatch')
            exps.update(k)
            observed=k
            rec=[ans.receipt[key] for key in ('base','candidate','restored','trace')]
        except Rejected as e:
            require(e.reason==truth and e.rollback,'bad rejection or rollback')
            observed=e.reason
            rec=[bind(a,b,r,t),e.code,e.rollback]
        if expected is not None:
            require(expected==observed,'expected '+str(name))
        stats[truth]+=1
        stats['all']+=1
        h.update(pack([name,observed,rec]))
        return observed
    examples={}
    def one(name,a,b,expected):
        examples[name]=check(a,b,name=name,expected=expected)
    one('exact_tie',[ONE],[TWO],[0])
    one('negative_tie',[TWO],[ONE],[-1])
    one('one_more_bit',[ONE],[TWO,2],[1])
    one('one_less_bit',[ONE,1],[TWO],[0])
    one('inexact_near_tie',[ONE],[TWO,1],'inexact')
    one('deep_low',[1],[HI],[138])
    one('deep_high',[HI],[1],[-138])
    one('mixed_sign_zero',[NEG,ONE,0],[0,NEG,ONE],[0])
    one('subnormal_up',[0x7fffff],[0x1000000],[1])
    one('subnormal_down',[0xffffff],[0x7fffff],'inexact')
    one('inexact_odd',[1,0x7fffff],[1],'inexact')
    one('overflow',[HI],[HI]*5,'inexact')
    one('zero_a',[0,NEG],[ONE],'zero')
    one('zero_b',[ONE],[0,NEG],'zero')
    one('nan_a',[0x7fc00000],[ONE],'nonfinite')
    one('inf_b',[ONE],[0xff800000],'nonfinite')
    one('nan_b',[ONE],[0xff800001],'nonfinite')
    one('carry',[0xfffffd]*257,[0xffffff]*257,[0])
    check([ONE,ONE,ONE,1],[TWO,1,0,1],2,False,'last-fails','inexact')
    check([ONE,0],[ONE,ONE],2,False,'last-zero','zero')
    check([ONE,ONE],[TWO,0x7f800000],2,True,'last-nonfinite','nonfinite')
    rng=random.Random(SEED)
    def rand(n):return rng.getrandbits(32)%n
    for j in range(N):
        r=1+rand(4)
        n=1+rand(23)
        m=1+rand(27)
        t=bool(j%2)
        def bits():
            exponent=(rand(255) if j%3==0 else 60+rand(135))
            x=(rand(2)<<31)|(exponent<<23)|rng.getrandbits(23)
            return x if rand(16) else x&NEG
        check([bits() for _ in range(n*r)],[bits() for _ in range(m*r)],r,t)
    # Exercise both ends of the proved integer range using unequal lengths.
    extreme=array('I',[HI])*((1<<20)+1)
    one('max_k',[1],extreme,[144])
    one('min_k',extreme,[1],[-144])
    return dict(stats=dict(stats),fixed=examples,range=[min(exps),max(exps)],
                checked_ranks=sum(exps.values()),zero_k=exps[0],negative_k=sum(v for k,v in exps.items() if k<0),
                distinct_k=len(exps),trace=h.hexdigest())


def reject(fn):
    try:
        fn()
    except (ValueError,TypeError):
        return
    raise AssertionError('accepted corrupt record')


def faults(g):
    t=False
    a=words([ONE,NEG,TWO,0])
    b=words([TWO,ONE,ONE,0])
    before=a+b
    y=g.balance(a,b,2)
    require(g.restore(a,b,2,y)==(a,b),'round trip')
    codes=[]
    for j,expected in enumerate((-5,-7,-8,-7,-9,-10,-11,-7),1):
        try:
            g._run(a,b,2,2,2,t,j)
        except Rejected as e:
            require(e.code==expected and e.rollback and a+b==before,'injected failure')
            codes.append(e.code)
        else:
            raise AssertionError('missing failure')
    for j,trial in enumerate((lambda:g.balance(a[:-1],b,2),lambda:g.balance(a,b,0),
                     lambda:g.balance(a,b,True),lambda:g.balance(b'',b,2),
                     lambda:g.balance(a,b,2,b_transposed=1),
                     lambda:g.balance(memoryview(a)[::2],b,2),
                     lambda:g.balance(array('d',[1.,2.]),b,2),
                     lambda:verify(a,b,2,replace(y,k=(0,0))),
                     lambda:verify(a,b,2,replace(y,b=b'!'+y.b[1:])),
                     lambda:g.restore(a,b,2,replace(y,a=y.a[:-1])),
                     lambda:g.restore(a,b,2,y,b_transposed=True),
                     lambda:g.restore(a,b,2,replace(y,receipt=dict(y.receipt,restored=''))),
                     lambda:g.restore(a[:-1]+b'!',b,2,y)),1):
        reject(trial)
    # Low-level length and alias negatives, before any buffer write.
    src=(W*8).from_buffer_copy(before)
    dest=(W*8)(*([7]*8))
    undo=(W*8)(*([8]*8))
    out=(I*(RECORD*2))()
    tests=[(src,7,dest,8,undo,8,out,len(out)),(src,8,dest,7,undo,8,out,len(out)),
           (src,8,dest,8,undo,7,out,len(out)),(src,8,dest,8,undo,8,out,len(out)-1),
           (src,8,src,8,undo,8,out,len(out))]
    for args in tests:
        require(g.fn(ctypes.byref(g.api),*args,2,2,2,0,0)==-1,'invalid buffer accepted')
        require(bytes(src)==before and set(dest)=={7} and set(undo)=={8},'invalid buffer written')
    return dict(rollback_codes=codes,adapter_rejections=j,buffer_rejections=len(tests),sample=list(sample(g)[0]))


def bench(g):
    r,n,m=16,4096,6144
    rng=random.Random(880173)
    def matrix(count,side):
        def one(i):
            rank=i%r if side else i//n
            bias=(2*rank-15)*(1 if side else -1)
            return (rng.getrandbits(1)<<31)|((92+bias+rng.getrandbits(6))<<23)|rng.getrandbits(23)
        return words(one(i) for i in range(count))
    a,b=matrix(r*n,False),matrix(r*m,True)
    def timed(fn):
        ns=[]
        for _ in range(3):
            start=time.process_time_ns()
            ans=fn()
            ns.append(time.process_time_ns()-start)
        return int(statistics.median(ns)),ans
    fast,val=timed(lambda:g.balance(a,b,r,check=False))
    slow,ref=timed(lambda:oracle.batch(a,b,r))
    require((val.a,val.b,list(val.k))==ref and all(val.k),'large result')
    return dict(shape=[r,n,m],words=r*(m+n),k=val.k,base=val.receipt['base'],candidate=val.receipt['candidate'],
                restored=val.receipt['restored'],trace=val.receipt['trace']),dict(adapter_ns=fast,oracle_ns=slow)


def run(engine):
    q=panel(engine)
    err=faults(engine)
    large,timing=bench(engine)
    proof=dict(seed=SEED,panel=q,faults=err,large=large,checks=engine.meta['checks'])
    files=['gauge.hia','emit.py','build.py','oracle.py','adapter.py','loop.c','exercise.py','quick.py']
    return dict(mode=engine.mode,machine=platform.machine(),python=platform.python_version(),facts=proof,
                same_input_sha=sha(pack(proof)),timing=timing,program=engine.meta['program'],
                hia_binary=engine.meta['binary'],loop_binary=engine.shim['binary'],
                sources={f:sha((ROOT/f).read_bytes()) for f in files})


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--lib',type=Path,default=ROOT)
    p.add_argument('--translated',action='store_true')
    p.add_argument('--out',type=Path)
    p.add_argument('--compare',type=Path)
    opts=p.parse_args()
    with session(opts.lib,opts.translated) as executor:
        result=run(executor)
    if opts.compare:
        other=json.loads(opts.compare.read_bytes())
        require(result['sources']==other['sources'] and result['same_input_sha']==other['same_input_sha']
                and pack(result['facts'])==pack(other['facts']),'panel differences')
    if opts.out:
        with opts.out.open('xb') as f:
            f.write(json.dumps(result,indent=2,sort_keys=True,allow_nan=False).encode()+b'\n')
    print(json.dumps(result,sort_keys=True))
