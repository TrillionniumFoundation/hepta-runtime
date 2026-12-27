"""Build HIA with the local Hepta compiler or build only the C11 streaming shim."""
import argparse,ctypes,hashlib,json,os,platform,subprocess,sys,tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parent
OPS={'word':1,'mac':5,'carry':1,'digit':2,'compare':3,'inside':3,'mid':2,'final':5}
I=ctypes.c_int64
TYPES=[ctypes.CFUNCTYPE(I,*([I]*arity)) for arity in OPS.values()]


class API(ctypes.Structure):
    _fields_=list(zip(OPS,TYPES,strict=True))

    def __init__(self,lib):
        super().__init__(*(fn(('rn_'+name,lib)) for name,fn in self._fields_))
        self._lib=lib


def sha(x):
    return hashlib.sha256(x).hexdigest()


def require(ok,msg):
    if not ok:
        raise ValueError(msg)


def smoke(lib):
    f=API(ctypes.CDLL(str(lib)))
    checks=0
    for h in range(65536):
        for l in (0,32767,32768,32769,65535):
            q=h+int(l>32768 or l==32768 and h%2==1)
            expected=-1 if (h&32640)==32640 or (q&32640)==32640 else q
            require(f.word(h*65536+l)==expected,'BF16 conversion')
            checks+=1
    for z in (-2**62,-65537,-65536,-65535,-1,0,1,65535,65536,65537,2**62):
        q=f.carry(z)
        require((q,f.digit(z,q))==divmod(z,65536),'quotient')
        checks+=1
    require(f.mac(11,2,3,-9,7)==2 and f.compare(-1,2,1)==1 and f.compare(-1,2,2)==-1,'arithmetic')
    require(f.inside(0,-1,0)==1 and f.inside(1,0,0)==f.inside(-2,0,0)==0,'budget')
    require(f.mid(256,265)==260 and f.mid(0,1)==-1,'midpoint')
    require(f.final(1,1,1,-1,1)==f.final(1,2,1,0,1)==1 and f.final(1,2,1,1,1)==0,'certificate')
    return checks+4


def native(out):
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    src=(ROOT/'radius.hia').read_bytes()
    program=assemble_program(src)
    lib=out/'radius_hia.so'
    compile_program_machine(emit_program_machine(program),program=program,output=lib,
                            linker='ld',timeout_seconds=90)
    record=dict(program=program.sha256,binary=sha(lib.read_bytes()),source=sha(src),
                build=sha(Path(__file__).read_bytes()),architecture=platform.machine(),
                checks=smoke(lib))
    (out/'hia.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
    print(json.dumps(record))


def compile_c(src,dest):
    flags=['-std=c11','-fPIC','-O3','-Wall','-Wextra','-Werror','-fno-fast-math','-ffp-contract=off',
           '-fexcess-precision=standard','-shared']
    subprocess.run([os.environ.get('CC','cc'),*flags,str(src),'-o',str(dest),'-lm'],check=True)


def shim(out):
    src=ROOT/'stream.c'
    dest=out/'stream.so'
    compile_c(src,dest)
    meta=dict(source=sha(src.read_bytes()),binary=sha(dest.read_bytes()),build=sha(Path(__file__).read_bytes()))
    (out/'stream.json').write_text(json.dumps(meta,sort_keys=True,indent=2)+'\n')
    print(json.dumps(meta))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('target',choices=['hia','shim'])
    p.add_argument('--out',type=Path,default=ROOT)
    options=p.parse_args()
    out=options.out.resolve()
    out.mkdir(parents=True,exist_ok=True)
    (native if options.target=='hia' else shim)(out)
