"""Standalone scalar HIA and C11 builds. No dependencies outside this directory."""
from emit import ROOT,ABI,UNIT,EXACT,BAD,generate
from pathlib import Path
from hashlib import sha256
import ctypes as C
import os,json,platform,subprocess,sys,argparse,struct

I=C.c_int64
class API(C.Structure):
    _fields_=[(name,C.CFUNCTYPE(I,*([I]*n))) for name,n in ABI.items()]

    def __init__(self,lib):
        super().__init__(*(fn(('gc_'+name,lib)) for name,fn in self._fields_))
        self.lib=lib


def sha(x):
    return sha256(x).hexdigest()


def need(ok,msg):
    if not ok:
        raise ValueError(msg)


def decode(w):
    x=struct.unpack('<f',struct.pack('<I',w))[0]
    if not abs(x)<float('inf'):
        return BAD
    sign=w>>31
    if not x:
        return sign<<24
    p,q=abs(x).as_integer_ratio()
    low=(p&-p).bit_length()-q.bit_length()
    high=p.bit_length()-q.bit_length()+int(p&(p-1)!=0)
    odd=p//(p&-p)
    return (((high+320)*1024+low+320)<<25)+(sign<<24)+odd


def smoke(lib):
    f=API(C.CDLL(str(lib)))
    n=0
    for e in range(256):
        for sign in (0,1):
            for frac in (0,1,2,3,7,1<<22,(1<<23)-1,*[1<<j for j in range(2,22)]):
                word=(sign<<31)|(e<<23)|frac
                need(f.word(word)==decode(word),'decode')
                n+=1
    z=328000
    one=f.word(0x3f800000)
    two=f.word(0x40000000)
    need(f.term(one,two,0,1,z)==z and f.term(one,two,0,-1,z)==-2,'term')
    need(f.term(f.word(0),f.word(2147483648),0,0,0)==-2,'signed zero')
    need(f.join(z,z+1025)==z+1024 and f.member(z,z)==1 and f.member(z,0)==1,'union')
    need(f.sum(z,z,0)==1<<32 and f.sum(z,z-1025*130,7)==8,'sum')
    need(f.gate(z,1<<32,1,1,0,1)==z+EXACT,'exact')
    need(f.gate(z-1025*149,1<<32,1,1,-1,0)==-3,'lattice')
    need(f.gate(z+1025*127,1<<32,1,1,1,0)==-4,'range')
    need(f.gate(z-25,1<<32,1,1,0,1)==-5,'strict')
    need(f.gate(z-25,1<<32,1,1,0,0)==z+1024-25,'matched')
    need(f.finish(1,1,1,1)==-6 and f.finish(1,1,0,1)==1,'final')
    need(f.gate(z,1<<32,3,2,0,0)==BAD and f.finish(3,2,0,0)==BAD,'incomplete')
    return dict(decode=n,checks=11)


def bind():
    need((ROOT/'certificate.hia').read_bytes()==generate(),'source changed')
    need(sys.byteorder=='little' and platform.machine()=='x86_64' and platform.system()=='Linux','platform')
    return dict(arch=platform.machine(),source=sha(generate()),emit=sha((ROOT/'emit.py').read_bytes()),
                build=sha(Path(__file__).read_bytes()))


def native(out):
    meta=bind()
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    p=assemble_program(generate())
    lib=out/'guard_hia.so'
    compile_program_machine(emit_program_machine(p),program=p,output=lib,linker='ld',timeout_seconds=90)
    rec=dict(meta,program=p.sha256,binary=sha(lib.read_bytes()),smoke=smoke(lib))
    (out/'hia.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True),flush=True)


def compile_c(src,lib,*extra):
    subprocess.run([os.environ.get('CC','cc'),'-std=c11','-fwrapv','-O3','-Wall','-Wextra','-Werror',
         '-fPIC','-shared',*extra,str(src),'-o',str(lib)],check=True)


def loop(out):
    src=ROOT/'layer.c'
    lib=out/'layer.so'
    compile_c(src,lib)
    rec=dict(binary=sha(lib.read_bytes()),source=sha(src.read_bytes()),build=sha(Path(__file__).read_bytes()))
    (out/'layer.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    return rec


def validate(folder):
    info=json.loads((folder/'hia.json').read_bytes())
    lib=folder/'guard_hia.so'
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
