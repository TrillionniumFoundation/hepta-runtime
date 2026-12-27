"""Isolated native HIA build and streaming adapter build."""
import argparse,ctypes,hashlib,json,os,platform,random,subprocess,sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
OPS={'step':5,'status':2,'mid':2,'update':4,'final':3}
I=ctypes.c_int64
D=1<<20
R=1<<16


class Kernel(ctypes.Structure):
    _fields_=[(k,ctypes.CFUNCTYPE(I,*([I]*n))) for k,n in OPS.items()]

    def __init__(self,lib):
        super().__init__(*(typ(('sm_'+k,lib)) for k,typ in self._fields_))
        self.lib=lib


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok,msg):
    if not ok:
        raise ValueError(msg)


def smoke(lib):
    op=Kernel(ctypes.CDLL(str(lib)))
    rng=random.Random(78133)
    tests=0
    for j in range(4096):
        a,b,v=[rng.choice([0,R-1,rng.randrange(R)]) for _ in range(3)]
        k=rng.choice([0,1,D-1,D,rng.randrange(D+1)])
        carry=rng.choice([0,D*D+D,rng.randrange(D*D+D)])
        prior=rng.randrange(3)
        out,rem=divmod(a*k*k+b*k+carry,R)
        exact=4*out+(0 if rem<v else 2 if rem>v else prior)
        require(op.step(4*carry+prior,a,b,v,k)==exact,'limb')
        tests+=1
    for i in range(-1,4):
        for j in range(-1,4):
            valid=(i==2)+2*(j==2) if 0<=i<=2 and 0<=j<=2 else -1
            require(op.status(i,j)==valid,'status')
            tests+=1
    for i in range(512):
        lo=rng.randrange(D)
        hi=rng.randrange(lo+2,D+2)
        k=(lo+hi)//2
        require(op.mid(lo,hi)==k,'midpoint')
        for m in range(4):
            a,b=(lo,k) if m else (k,hi)
            require(op.update(lo,hi,k,m)==(a<<21)+b,'update')
            tests+=1
        require(op.update(lo,hi,k+1,1)==-1 and op.update(lo,hi,k,4)==-1,'fault')
        tests+=2
    for k in [-1,0,D-1,D,D+1]:
        for status in [-1,0,1,3]:
            for after in [-1,0,1,2,3,4]:
                valid=not status and (k==D and after==-1 or 0<=k<D and 1<=after<=3)
                require(op.final(k,status,after)==(k if valid else -1),'endpoint')
                tests+=1
    for t in [(-1,0,0,0,0),(3,1,1,1,1),(4*(D*D+D+1),0,0,0,0),
              (0,R,0,0,D),(0,0,-1,0,D),(0,0,0,R,D),(0,0,0,0,D+1)]:
        require(op.step(*t)==-1,'invalid digit')
        tests+=1
    return tests


def native(out):
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    source=(HERE/'mixture.hia').read_bytes()
    program=assemble_program(source)
    dest=out/'mix_hia.so'
    compile_program_machine(emit_program_machine(program),program=program,output=dest,
                            linker='ld',timeout_seconds=90)
    return dict(source=sha(source),program=program.sha256,binary=sha(dest.read_bytes()),
                checks=smoke(dest),architecture=platform.machine())


def compile_c(src,dest):
    subprocess.run([os.environ.get('CC','cc'),'-std=c11','-O3','-fPIC','-shared','-Wall','-Wextra','-Werror',
                    '-fwrapv',str(src),'-o',str(dest)],check=True)


def driver(out):
    src=HERE/'loop.c'
    dest=out/'mix_loop.so'
    compile_c(src,dest)
    return dict(source=sha(src.read_bytes()),binary=sha(dest.read_bytes()))


def run(task,out):
    out.mkdir(parents=True,exist_ok=True)
    entry=(native if task=='hia' else driver)(out)
    entry['build']=sha(Path(__file__).read_bytes())
    (out/(task+'.json')).write_text(json.dumps(entry,sort_keys=True,indent=2)+'\n')
    print(json.dumps(entry))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('task',choices=['hia','loop'])
    p.add_argument('--out',type=Path,default=HERE)
    ns=p.parse_args()
    run(ns.task,ns.out.resolve())
