"""Scalar HIA kernel and C11 deterministic traversal. No dependencies outside this directory."""
from emit import ROOT,ABI,B,D,BAD,generate
from pathlib import Path
from hashlib import sha256
import ctypes as C
import os,json,platform,subprocess,sys,argparse,struct

I=C.c_int64
class API(C.Structure):
    _fields_=[(name,C.CFUNCTYPE(I,*([I]*n))) for name,n in ABI.items()]

    def __init__(self,lib):
        super().__init__(*(fn(('cb_'+name,lib)) for name,fn in self._fields_))
        self.lib=lib


def sha(x):
    return sha256(x).hexdigest()


def need(ok,msg):
    if not ok:
        raise ValueError(msg)


def smoke(lib):
    f=API(C.CDLL(str(lib)))
    tests=0
    def check(x,y):
        nonlocal tests
        tests+=1
        need(x==y,f'test {tests}: {x} != {y}')
    for a in (0,1,B//2,B-1,B,-1):
        for t in (0,1,5*B,3*B*B+5*B,3*B*B+5*B+1):
            check(f.block(*([a]*6),t),3*a*a+t if 0<=a<B and t<=3*B*B+5*B else BAD)
    for x in (0,1,B-1):
        for y in (0,1,B-1):
            for c in (0,1):
                check(f.sum(x,y,c),x+y+c)
                check(f.round(x,c,1),x+c)
                check(f.round(x,c,0),x)
                check(f.compare(x,y,c),c or (x>y)-(x<y))
    for kind in (0,1):
        for l in (-1,0,1):
            for h in (-1,0,1):
                check(f.judge(kind,l,h),BAD if l>h else 1 if l>=kind else 0 if h<kind else 2)
    for i in range(21):
        check(f.alpha(i),800<<i)
    for i in range(1,513):
        for m in (1,D-1,D):
            check(f.coef(m,i,0),(D-m)*i)
            check(f.coef(m,i,1),m*(513-i))
    for i in range(13):
        for j in range(22):
            for m in (1,D,6*D):
                x=(4*D)>>j if j<21 else 0
                check(f.factor(m,i,j),(((1<<i)-1)*m+x)<<(12-i))
    for slot in range(88):
        mix=int(slot%22==21)
        check(f.record(slot,0,512,D-1),mix)
        check(f.record(slot,0,512,6*D if mix else D),BAD)
        check(f.step(slot,slot,0,1,3,0),slot+1)
        check(f.step(slot,slot,1,2,1,0),slot+1)
        for bad in [(slot,slot,1,2,1,2),(slot,slot,1,2,2,0),(slot,slot,0,1,1,0),
                    (slot,slot,1,3,1,0),(slot,slot+1,1,2,1,0)]:
            check(f.step(*bad),BAD)
    for n in [87,88,89]:
        for count in [175,176,177]:
            check(f.done(n,count),1 if n==88 and count==176 else BAD)
    return tests


def bind():
    need((ROOT/'bounds.hia').read_bytes()==generate(),'source changed')
    need(platform.machine()=='x86_64' and platform.system()=='Linux','platform')
    return dict(arch=platform.machine(),source=sha(generate()),emit=sha((ROOT/'emit.py').read_bytes()),
                build=sha(Path(__file__).read_bytes()))


def native(out):
    meta=bind()
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    p=assemble_program(generate())
    lib=out/'bound_hia.so'
    compile_program_machine(emit_program_machine(p),program=p,output=lib,linker='ld',timeout_seconds=90)
    rec=dict(meta,program=p.sha256,binary=sha(lib.read_bytes()),smoke=smoke(lib))
    (out/'hia.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True),flush=True)


def compile_c(src,lib,*extra):
    subprocess.run([os.environ.get('CC','cc'),'-std=c11','-fwrapv','-O3','-Wall','-Wextra','-Werror',
         '-fPIC','-shared',*extra,str(src),'-o',str(lib)],check=True)


def loop(out):
    src=ROOT/'traverse.c'
    lib=out/'traverse.so'
    compile_c(src,lib)
    rec=dict(binary=sha(lib.read_bytes()),source=sha(src.read_bytes()),build=sha(Path(__file__).read_bytes()))
    (out/'traverse.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    return rec


def validate(folder):
    info=json.loads((folder/'hia.json').read_bytes())
    lib=folder/'bound_hia.so'
    need(all(info[k]==v for k,v in bind().items()),'metadata')
    need(info['binary']==sha(lib.read_bytes()),'binary')
    return info,lib


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('job',choices=['all','hia','loop','verify'])
    parser.add_argument('--out',type=Path,default=ROOT)
    args=parser.parse_args()
    folder=args.out.resolve()
    folder.mkdir(parents=True,exist_ok=True)
    if args.job in ('all','hia'):
        native(folder)
    if args.job in ('all','loop'):
        print(json.dumps(loop(folder)))
    if args.job=='verify':
        record,path=validate(folder)
        need(smoke(path)==record['smoke'],'executable checks')
        print(json.dumps(record))
