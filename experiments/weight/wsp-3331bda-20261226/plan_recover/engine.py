from pathlib import Path
from collections import Counter
import os,sys,ctypes,struct,itertools
from emit import ABI,generate,BITS
from schema_probe import sha

BASE=Path(__file__).resolve().parent


def require(value,message):
    if not value:
        raise ValueError(message)


def build(root,native):
    src=(BASE/'recover.hia').read_bytes()
    require(src==generate(),'HIA drift')
    if not native:
        return {'source':sha(src),'binary':None}
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import compile_program_machine,emit_program_machine
    prog=assemble_program(src)
    lib=root/'recover.so'
    compile_program_machine(emit_program_machine(prog),program=prog,output=lib,linker='ld',timeout_seconds=90)
    return dict(source=sha(src),binary=sha(lib.read_bytes()),program=prog.sha256)


def reference(fn,*args):
    if fn=='equal':
        return int(args[:4]==args[4:])
    if fn=='word':
        return {(2,0,BITS,0):BITS,(2,BITS,0,1):0}.get(args,-1)
    if fn=='edge':
        u,v=args
        return v if v in {0:[1],1:[2,8],2:[3],3:[4,5],4:[5],5:[6],6:[7]}.get(u,()) else -1
    s,p,r,*ok=args
    if ok!=[1]*6+[0]:
        return -1
    if s in (1,8):
        return (10 if s==1 else 17) if p==r==0 else -1
    if p!=1:
        return -1
    if r==0:
        return {2:11,3:12,4:12,5:13}.get(s,-1)
    return {5:14,6:15,7:16}.get(s,-1) if r==1 else -1


class Ops:
    def __init__(self,root,pin):
        self.ops={}
        self.calls=Counter()
        if pin is not None:
            path=root/'recover.so'
            require(sha(path.read_bytes())==pin,'HIA identity')
            self.lib=ctypes.CDLL(str(path))
            for fn,n in ABI.items():
                f=getattr(self.lib,'rr_'+fn)
                f.argtypes=[ctypes.c_int64]*n
                f.restype=ctypes.c_int64
                self.ops[fn]=f

    def __call__(self,fn,*args):
        require(len(args)==ABI[fn] and all(type(v) is int and -(1<<63)<=v<1<<63 for v in args),'ABI')
        self.calls[fn]+=1
        oracle=reference(fn,*args)
        if self.ops:
            actual=self.ops[fn](*args)
            require(actual==oracle,'native control')
            return actual
        return oracle

    def equal(self,a,b):
        return bool(self('equal',*struct.unpack('<8q',bytes.fromhex(a+b))))


def controls(ops):
    for p,q in itertools.product(range(-1,10),repeat=2):
        ops('edge',p,q)
    for i,x,y,rev in itertools.product((-1,0,1,2,3,4),(-1,0,1,BITS),(-1,0,BITS,BITS+1),(-1,0,1,2)):
        ops('word',i,x,y,rev)
    for a in range(9):
        ops('equal',*(int(j==a) for j in range(8)))
    for s,p,r in itertools.product(range(10),range(3),range(3)):
        for mask in range(128):
            ops('action',s,p,r,*[(mask>>k)&1 for k in range(7)])
    return dict(ops.calls)
