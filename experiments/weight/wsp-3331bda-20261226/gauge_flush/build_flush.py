"""Build and verify the incremental HIA and C11 modules."""
from emit_flush import ABI,ROOT,generate,BAD
import ctypes as C
from pathlib import Path
from hashlib import sha256
import argparse,json,os,platform,struct,subprocess,sys

I=C.c_int64


class API(C.Structure):
    _fields_=[(n,C.CFUNCTYPE(I,*([I]*v))) for n,v in ABI.items()]

    def __init__(self,dll):
        super().__init__(*(func(('gf_'+n,dll)) for n,func in self._fields_))
        self.dll=dll


def sha(raw):
    return sha256(raw).hexdigest()


def need(ok,msg):
    if not ok:
        raise ValueError(msg)


def sources():
    need(sys.byteorder=='little' and platform.machine()=='x86_64' and platform.system()=='Linux','platform')
    need((ROOT/'flush.hia').read_bytes()==generate(),'source drift')
    return {k:sha((ROOT/k).read_bytes()) for k in ('build_flush.py','emit_flush.py','flush.hia')}


def encode(low,high):
    return (high+320)*1024+low+320


def smoke(path):
    f=API(C.CDLL(str(path)))
    checks=0
    for e in range(256):
        for frac in (0,1,2,3,7,1<<22,0x7fffff):
            bits=(e<<23)|frac
            for low,high in ((-149,128),(-148,-148),(-126,-126),(-115,2),(-5,1),(0,0),(100,127)):
                for robust in (0,1):
                    if e==255:
                        expect=-1
                    elif robust and e==0 and frac:
                        expect=-11
                    else:
                        val=struct.unpack('<f',struct.pack('<I',bits))[0]
                        p,q=val.as_integer_ratio()
                        expect=5 if (p<<max(0,-low))%(q<<max(low,0))==0 and val<=2.**high else -8
                    code=f.bucket(encode(low,high),e,bits,bits,1,4,robust)
                    need(code==expect,'single bucket')
                    checks+=1
    need(f.bucket(encode(-149,-148),0,3,2,2,0,0)==2,'subnormal mixed')
    need(f.weights(0x7fffffff,0,5,5)==1 and f.weights(1,99,2,2)==-12,'weight')
    need(f.lattice(encode(-126,1),0)==1 and f.lattice(encode(-126,1),-1)==-13,'lattice')
    need(f.done(2,2,2)==1 and f.done(2,1,2)==BAD and f.done(2,2,1)==BAD,'coverage')
    return dict(buckets=checks,families=4)


def native(out):
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    pins=sources()
    prog=assemble_program(generate())
    lib=out/'ftz_hia.so'
    compile_program_machine(emit_program_machine(prog),program=prog,output=lib,linker='ld',timeout_seconds=90)
    info=dict(sources=pins,binary=sha(lib.read_bytes()),program=prog.sha256,checks=smoke(lib))
    (out/'hia.json').write_text(json.dumps(info,sort_keys=True,indent=2)+'\n')
    print(json.dumps(info,sort_keys=True),flush=True)


def verify(out):
    info=json.loads((out/'hia.json').read_bytes())
    lib=out/'ftz_hia.so'
    need(info['sources']==sources() and info['binary']==sha(lib.read_bytes()),'digest')
    return info,lib


def cc(src,dest,*flags):
    subprocess.run([os.environ.get('CC','cc'),'-std=c11','-fwrapv','-fno-fast-math','-ffp-contract=off',
                    '-msse2','-O3','-fPIC','-shared','-Wall','-Wextra','-Werror',*flags,
                    str(src),'-o',str(dest)],check=True)


def layer(out):
    src=ROOT/'group.c'
    dest=out/'group.so'
    cc(src,dest)
    info=dict(source=sha(src.read_bytes()),binary=sha(dest.read_bytes()))
    (out/'group.json').write_text(json.dumps(info,sort_keys=True,indent=2)+'\n')
    return info


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('mode',choices=['hia','all','loop','verify'])
    p.add_argument('--out',type=Path,default=ROOT)
    args=p.parse_args()
    root=args.out.resolve()
    root.mkdir(parents=True,exist_ok=True)
    if args.mode in ('hia','all'):
        native(root)
    if args.mode in ('loop','all'):
        print(json.dumps(layer(root)))
    if args.mode=='verify':
        record,lib=verify(root)
        need(record['checks']==smoke(lib),'smoke')
        print(json.dumps(record))
