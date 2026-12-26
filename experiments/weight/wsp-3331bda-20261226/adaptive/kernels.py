"""ABI, independent Python oracle and differential arithmetic checks."""
import ctypes,hashlib,os,struct,random,sys,tempfile,itertools
from pathlib import Path

CAP=125829
MIN=41944
ERR=0x7ff8000000000000
NMAX=4324*2*(CAP-MIN+1)

def bits(x):
    return struct.unpack('<q',struct.pack('<d',x))[0]

def value(b):
    return struct.unpack('<d',struct.pack('<q',b))[0]

def digest(b):
    return hashlib.sha256(b).hexdigest()

class Golden:
    @staticmethod
    def meet(a,b,c,d):
        lo,hi=max(a,c),min(b,d)
        return (lo+CAP)*262144+hi+CAP if min(a,c)>=-CAP and max(b,d)<=CAP and lo<=hi else -1
    @staticmethod
    def rank(n,w,s,i):
        return (16777217*w+s)*64+i if (0<=i<64 and 1<=w<=n and 2<=n<=4096 and
               w*w+n-w<=s<=w*n) else -1
    @staticmethod
    def next(n,spent):
        return (1 if n==1 else 2 if spent<2 else 0) if 0<=spent<=2 and 0<n<=NMAX else 0
    @staticmethod
    def confirm(rows,bad,actions,bound):
        return int((rows,bad,actions,bound)==(64,0,0,1))
    @staticmethod
    def add(w,t,n,ok):
        x=value(w)
        if n!=1 or ok!=1 or not MIN<=abs(t)<=CAP or not (w==0 or 2.**-14<=abs(x)<2):
            return ERR
        return bits(x+t*2.**-20)

class Native:
    def __init__(self,root):
        sys.path.insert(0,os.environ['COMPILER'])
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import compile_program_machine,emit_program_machine
        src=Path(__file__).with_name('mixed.hia').read_bytes()
        prog=assemble_program(src)
        out=root/'policy.so'
        compile_program_machine(emit_program_machine(prog),program=prog,output=out,linker='ld',timeout_seconds=30)
        self.lib=ctypes.CDLL(str(out))
        self.ids=dict(source=digest(src),program=prog.sha256,binary=digest(out.read_bytes()))
        for name in ['meet','rank','next','confirm','add']:
            fn=getattr(self.lib,'wsp_'+name)
            fn.argtypes=[ctypes.c_int64]*(2 if name=='next' else 4)
            fn.restype=ctypes.c_int64
            setattr(self,name,fn)

def qualify(impl):
    if not __debug__:
        raise RuntimeError('assertions required')
    result={}
    def test(name,*args):
        actual=getattr(impl,name)(*args)
        expected=getattr(Golden,name)(*args)
        assert actual==expected,(name,args,actual,expected)
        result[name]=result.get(name,0)+1
    randoms=random.Random(291384)
    for _ in range(16000):
        w=(randoms.randint(1009,1023)<<52)|randoms.getrandbits(52)
        if randoms.getrandbits(1):
            w-=1<<63
        step=randoms.choice((-1,1))*randoms.randint(MIN,CAP)
        test('add',w,step,1,1)
        test('meet',*(randoms.randint(-CAP-1,CAP+1) for _ in range(4)))
        n=randoms.randint(2,4096)
        w=randoms.randint(1,n)
        test('rank',n,w,randoms.randint(w*w+n-w,w*n),randoms.randrange(64))
    for t in (-CAP,-MIN,MIN,CAP):
        x=-t*2.**-20
        for j in range(-5,6):
            test('add',bits(x)+j,t,1,1)
    extremes=[-2**63,-1,0,1,2,2**63-1]
    for w in extremes+[bits(a) for a in [-2.,2.,1.,-1.,-0.,2**-14,2**-15,float('nan'),float('inf')]]:
        for step in extremes+[MIN-1,MIN,CAP,CAP+1,-CAP,-MIN]:
            for n,ok in ((1,1),(1,0),(0,1),(2,1)):
                test('add',w,step,n,ok)
    for a,b in itertools.product(extremes+[NMAX,NMAX+1],extremes):
        test('next',a,b)
    for args in itertools.product([64,0,63,65],extremes,extremes,extremes):
        test('confirm',*args)
    for a in extremes:
        for index in range(4):
            for name,args in [('meet',[-CAP,CAP,MIN,CAP]),('rank',[5,3,11,16])]:
                args[index]=a
                test(name,*args)
    return result

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as path:
        ops=Native(Path(path))
        print(ops.ids,qualify(ops))
