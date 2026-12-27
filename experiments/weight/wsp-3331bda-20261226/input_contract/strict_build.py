"""Pinned Hepta native code generation. No service calls or scalar exports."""
from strict_emit import NAME,generate,ROOT
from emit import MAX
from pathlib import Path
from hashlib import sha256
import os,sys,json,argparse,platform

UPSTREAM='321daf28ef230a532f0f382469a9f6fc4f4fa249'
BACKEND='929d12c5e99c8df5cc8c138aad7e9d527560b31dd8953126beec0a2920f0febe'


def sha(b):
    return sha256(b).hexdigest()


def require(ok,what):
    if not ok:
        raise ValueError(what)


def pins():
    require(sys.byteorder=='little' and platform.machine()=='x86_64' and
            platform.system()=='Linux','platform')
    require(generate()==(ROOT/'strict.hia').read_bytes(),'source')
    return {p:sha((ROOT/p).read_bytes()) for p in ('emit.py','strict_emit.py','strict.hia','strict_build.py','sources.json')}


def build(target):
    meta=pins()
    compiler=Path(os.environ['COMPILER']).resolve()
    for n,pin in json.loads((ROOT/'sources.json').read_bytes()).items():
        b=(compiler/'hepta'/n).read_bytes()
        require(len(b)==pin['bytes'] and sha(b)==pin['sha256'],'compiler '+n)
    require('hepta' not in sys.modules,'loaded compiler')
    sys.path.insert(0,str(compiler))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine,_implementation_hash
    require(_implementation_hash()==BACKEND,'backend')
    program=assemble_program(generate())
    image=emit_program_machine(program,foreign_buffer_exports=((NAME,MAX),))
    target.mkdir(parents=True,exist_ok=True)
    lib=target/'strict.so'
    record=target/'strict_hia.json'
    require(not lib.exists() and not record.exists(),'fresh output directory required')
    compile_program_machine(image,program=program,output=lib,kind='shared',linker='ld',timeout_seconds=40)
    r=dict(pins=meta,profile='hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1',
           upstream=UPSTREAM,backend=BACKEND,program=program.sha256,object=sha(image.object_bytes),
           binary=sha(lib.read_bytes()),entry=NAME,extent=MAX)
    with record.open('x') as f:
        f.write(json.dumps(r,sort_keys=True,indent=2)+'\n')
    return r


def verify(target):
    meta=json.loads((target/'strict_hia.json').read_bytes())
    require(meta['pins']==pins() and meta['backend']==BACKEND and meta['upstream']==UPSTREAM and
            meta['entry']==NAME and meta['extent']==MAX,'receipt')
    require(meta['binary']==sha((target/'strict.so').read_bytes()),'shared library')
    return meta


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--out',type=Path,default=ROOT)
    p.add_argument('--check',action='store_true')
    a=p.parse_args()
    print((verify if a.check else build)(a.out.resolve()))
