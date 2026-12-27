"""CLI for the native HIA component and the C11 in-memory batch driver."""
from emit import ROOT,OPS,BAD,DIGITS,generate
from oracle import shifted,units
from hashlib import sha256
from pathlib import Path
import json,os,sys,ctypes,subprocess,platform,argparse

I=ctypes.c_int64
class API(ctypes.Structure):
    _fields_=[(key,ctypes.CFUNCTYPE(I,*([I]*n))) for key,n in OPS.items()]
    def __init__(self,dll):
        super().__init__(*(func(('gn_'+key,dll)) for key,func in self._fields_))
        self.dll=dll


def sha(raw):
    return sha256(raw).hexdigest()


def require(ok,why):
    if not ok:
        raise ValueError(why)


def binding():
    require(platform.machine()=='x86_64' and platform.system()=='Linux','Linux x86_64 only')
    src=(ROOT/'gauge.hia').read_bytes()
    require(src==generate(),'different HIA source')
    return dict(source=sha(src),generator=sha((ROOT/'emit.py').read_bytes()),architecture=platform.machine(),
        build=sha(Path(__file__).read_bytes()),oracle=sha((ROOT/'oracle.py').read_bytes()))


def smoke(path):
    f=API(ctypes.CDLL(str(path)))
    stats={'FP32':0,'scale':0,'decision':0,'boundaries':0}
    for sign in (0,1):
        for e in range(256):
            for frac in (0,1,2,3,7,1<<22,(1<<23)-1):
                w=sign<<31|e<<23|frac
                q=f.packet(w)
                if e==255:
                    require(q==BAD,'nonfinite descriptor')
                else:
                    require(q>=0,'finite descriptor')
                    power=q>>48
                    square=f.deposit(0,q,0)+(f.deposit(0,q,1)<<24)
                    require((square<<(2*power))==units(w)**2,'energy')
                stats['FP32']+=1
                for k in (-276,-144,-127,-24,-23,-1,0,1,23,24,127,144,276):
                    v=f.scale(w,k)
                    try:
                        wanted=shifted(w,k)
                    except ValueError:
                        wanted=BAD
                    require(v==wanted,'word conversion')
                    if v!=BAD:
                        require(f.scale(v,-k)==w,'inverse')
                    stats['scale']+=1
    # For every possible pair of heads, use exact representatives with all
    # three aligned mantissa orders and require strict left slack.
    for a in range(DIGITS):
        for b in range(DIGITS):
            for sign in (-1,0,1):
                u,v=(2+sign)<<(2*a),2<<(2*b)
                k=f.choose(a,b,sign,DIGITS)
                require(-144<=k<=144 and f.optimal(a,b,sign,k)==k,'choice')
                def cost(j):
                    return (u<<(300+2*j))+(v<<(300-2*j))
                require(cost(k-1)>cost(k) and cost(k+1)>=cost(k),'minimum')
                require(f.optimal(a,b,sign,k-1)==BAD and f.optimal(a,b,sign,k+1)==BAD,'neighbors')
                stats['decision']+=1
    for err in (f.packet(-1),f.packet(1<<32),f.scale(1,277),f.scale(1,-277),
                f.deposit(0,0,2),f.deposit((1<<48)-1,1,0),f.flush(1<<48,0),
                f.anchor(0,4,288),f.compare(2,3,4),f.choose(-1,0,0,DIGITS),
                f.choose(0,-1,0,DIGITS),f.choose(0,0,0,DIGITS-1),f.match(1,2,2,3),
                f.match(1,2,0,1),f.done(1,1,2,2,1,0),f.done(1,1,2,2,2,1)):
        require(err==BAD,'bad packet accepted')
        stats['boundaries']+=1
    return stats


def native(out):
    src=binding()
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    prog=assemble_program((ROOT/'gauge.hia').read_bytes())
    lib=out/'gauge.so'
    compile_program_machine(emit_program_machine(prog),program=prog,output=lib,
                            linker='ld',timeout_seconds=90)
    data=dict(src,program=prog.sha256,binary=sha(lib.read_bytes()),checks=smoke(lib))
    (out/'hia.json').write_text(json.dumps(data,sort_keys=True,indent=2)+'\n')
    print(json.dumps(data,sort_keys=True),flush=True)


def cc(src,out,extra=()):
    subprocess.run([os.environ.get('CC','cc'),'-std=c11','-Wall','-Wextra','-Werror',
        '-O3','-fPIC','-shared','-fwrapv',*extra,str(src),'-o',str(out)],check=True)


def shim(out):
    src=ROOT/'loop.c'
    binary=out/'loop.so'
    cc(src,binary)
    data=dict(source=sha(src.read_bytes()),binary=sha(binary.read_bytes()),build=sha(Path(__file__).read_bytes()))
    (out/'loop.json').write_text(json.dumps(data,sort_keys=True,indent=2)+'\n')
    return data


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('mode',choices=['hia','loop','all','verify'])
    p.add_argument('--out',type=Path,default=ROOT)
    opts=p.parse_args()
    folder=opts.out.resolve()
    folder.mkdir(parents=True,exist_ok=True)
    if opts.mode in ('all','hia'):
        native(folder)
    if opts.mode in ('all','loop'):
        print(json.dumps(shim(folder),sort_keys=True))
    if opts.mode=='verify':
        info=json.loads((folder/'hia.json').read_bytes())
        lib=folder/'gauge.so'
        require(all(info[k]==v for k,v in binding().items()),'source or architecture')
        require(sha(lib.read_bytes())==info['binary'],'HIA digest')
        require(smoke(lib)==info['checks'],'executable smoke')
        print(json.dumps(info,sort_keys=True))
