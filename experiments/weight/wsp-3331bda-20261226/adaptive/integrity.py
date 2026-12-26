"""A trusted error-correction baseline with no forward oracle.

One damaged F64 payload word is correctable. Two distinct damaged words
are detectable. The optional original-file digest is always checked by the
harness before a proposed site is used. No training or model improvement.
"""
from trial import *
import ctypes,itertools
from functools import reduce
from operator import xor

def compile_code(root):
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import compile_program_machine,emit_program_machine
    src=Path(__file__).with_name('integrity.hia').read_bytes()
    prog=assemble_program(src)
    out=root/'integrity.so'
    compile_program_machine(emit_program_machine(prog),program=prog,output=out,linker='ld',timeout_seconds=30)
    lib=ctypes.CDLL(str(out))
    for name,count in [('wsp_fold',2),('wsp_decode',4),('wsp_finish',3)]:
        fn=getattr(lib,name)
        fn.argtypes=[ctypes.c_int64]*count
        fn.restype=ctypes.c_int64
    return lib,dict(source=digest(src),program=prog.sha256,binary=digest(out.read_bytes()))

BANKS=[tuple(range(4324))]+[tuple(j for j in range(4324) if (j>>k)&1) for k in range(13)]
def checks(payload,fold):
    w=struct.unpack('<4324q',payload)
    return [reduce(fold,(w[i] for i in bank),0) for bank in BANKS]

def locate(lib,delta):
    t=0
    for bit,s in enumerate(delta[1:]):
        t=lib.wsp_decode(t,1<<bit,delta[0],s)
    return lib.wsp_finish(t,1,len(delta)-1)
def heal(lib,payload,stored,pin):
    if len(stored)!=14 or len(payload)!=4324*8:
        return None
    observed=checks(payload,lib.wsp_fold)
    delta=[lib.wsp_fold(a,b) for a,b in zip(stored,observed,strict=True)]
    pos=locate(lib,delta)
    if pos<0:
        return None
    old=struct.unpack_from('<q',payload,8*pos)[0]
    new=lib.wsp_fold(old,delta[0])
    candidate=payload[:8*pos]+struct.pack('<q',new)+payload[8*pos+8:]
    ok=int(digest(PREFIX+candidate)==pin)
    if lib.wsp_finish(pos,ok,13)!=pos:
        return None
    return pos,candidate

def test(lib):
    rnd=random.Random(763485)
    n=0
    for i in range(4324):
        u=rnd.randrange(1,1<<64)-(1<<63)
        if not u:
            u=1
        assert lib.wsp_fold(u,-1)==~u
        d=[u]+[u if (i>>b)&1 else 0 for b in range(13)]
        assert locate(lib,d)==i
        n+=1
        for j in [(i+1)%4324,(i+2187)%4324]:
            for v in (u, u^97 if u!=97 else -1):
                dual=[v]+[v if (j>>b)&1 else 0 for b in range(13)]
                assert locate(lib,list(map(xor,d,dual)))<0
                n+=1
    assert locate(lib,[1]*14)<0
    assert locate(lib,[1]*10)<0
    assert lib.wsp_finish(22,0,13)<0
    # A four-corner pattern with identical changes has no syndromes.
    # Three corners alone can falsely point at the fourth. The prior
    # digest prevents accepting this out-of-scope correction.
    clean=b'\0'*(4324*8)
    triple=(struct.pack('<q',7)*3)+clean[24:]
    delta=checks(triple,xor)
    assert locate(lib,delta)==3
    assert heal(lib,triple,[0]*14,digest(PREFIX+clean)) is None
    return n

def main(path):
    if not __debug__:
        raise RuntimeError('checks required')
    clean,_,_=fixture(path)
    pristine=serialize(clean)
    trusted=checks(pristine[len(PREFIX):],xor)
    pin=digest(pristine)
    summary={}
    with tempfile.TemporaryDirectory() as d:
        lib,ids=compile_code(Path(d))
        count=test(lib)
        assert checks(pristine[len(PREFIX):],lib.wsp_fold)==trusted
        for i in range(96):
            damaged,faults=damage(clean,i)
            raw=serialize(damaged)[len(PREFIX):]
            answer=heal(lib,raw,trusted,pin)
            if answer is not None:
                j,fixed=answer
                assert PREFIX+fixed==pristine
                assert len(faults)==1 and j==OFFSET[faults[0][0]]+faults[0][1]
            assert (answer is not None)==(len(faults)==1)
            group={0:'clean',1:'single',2:'double'}[len(faults)]
            summary.setdefault(group,Counter()).update(n=1,corrected=int(answer is not None))
    return dict(fixture=PIN,original=pin,hia=ids,synthetic_trials=count,results=summary,stored_bytes=14*8+32,
        activated=False)
if __name__=='__main__':
    print(json.dumps(main(Path(sys.argv[1])),sort_keys=True))
