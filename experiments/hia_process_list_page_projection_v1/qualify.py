#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exact original Rust typed projection versus two actual x86-64 machine backends."""
import argparse,ctypes,hashlib,json,mmap,os,random,struct,subprocess,sys,time,types
from pathlib import Path

def require(ok,msg):
    if not ok:raise ValueError(msg)
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def enc(x):return (json.dumps(x,sort_keys=True,indent=2)+'\n').encode()
def module(path,name):
    raw=path.read_bytes();m=types.ModuleType(name);m.__file__=str(path);exec(compile(raw,str(path),'exec',dont_inherit=True),m.__dict__);return m
U64=(1<<64)-1;MAX_ROWS=508400
INVALID=0xffffffff;SMALL=0xfffffffe;WORK_SMALL=0xfffffffc
class Native:
    def __init__(self,fn,keep):
        self.fn=fn;self.keep=keep;self.calls=0
        fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;fn.restype=ctypes.c_uint64
    @classmethod
    def flat(cls,raw):
        mapping=mmap.mmap(-1,len(raw),prot=mmap.PROT_READ|mmap.PROT_WRITE)
        mapping.write(raw);at=ctypes.addressof(ctypes.c_char.from_buffer(mapping))
        libc=ctypes.CDLL(None,use_errno=True);libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
        require(libc.mprotect(at,len(raw),mmap.PROT_READ|mmap.PROT_EXEC)==0,'native executable mapping refused')
        return cls(ctypes.CFUNCTYPE(ctypes.c_uint64,*([ctypes.c_void_p,ctypes.c_uint64]*3))(at),mapping)
    @classmethod
    def direct(cls,path):
        lib=ctypes.CDLL(str(path));return cls(lib.f0,lib)
    def call(self,raw,outcap,workcap,used_work=0):
        src=ctypes.create_string_buffer(b'\x11'*16+raw+b'\x12'*16)
        dst=ctypes.create_string_buffer(b'\x21'*16+b'\xa5'*outcap+b'\x22'*16)
        scratch=ctypes.create_string_buffer(b'\x31'*16+b'\xa6'*workcap+b'\x32'*16)
        before=(src.raw,dst.raw,scratch.raw)
        result=self.fn(ctypes.addressof(src)+16,len(raw),ctypes.addressof(dst)+16,outcap,ctypes.addressof(scratch)+16,workcap);self.calls+=1
        require(src.raw==before[0],'source or input guard changed')
        require(dst.raw[:16]==before[1][:16] and dst.raw[16+outcap:]==before[1][16+outcap:],'output guard changed')
        require(scratch.raw[:16]==before[2][:16] and scratch.raw[16+workcap:]==before[2][16+workcap:],'workspace guard changed')
        if result>=WORK_SMALL:
            require(dst.raw==before[1] and scratch.raw==before[2],'preflight refusal modified output/workspace')
            return result,b''
        require(result<=outcap,'returned output extent exceeds buffer')
        require(dst.raw[16+result:]==before[1][16+result:],'unused output tail changed')
        require(scratch.raw[16+used_work:]==before[2][16+used_work:],'unused workspace tail changed')
        return result,dst.raw[16:16+result]
def frame(rows,host):
    head=bytearray(48+len(rows)*48)
    def add(text):
        raw=text.encode('utf-8')
        if not raw:return (0,0)
        at=len(head);head.extend(raw);return at,len(raw)
    h=add(host) if host is not None else (0,0)
    struct.pack_into('<8s5Q',head,0,b'PJPSQ001',len(rows),host is not None,*h,0)
    for i,(ident,host,ts) in enumerate(rows):
        identspan=add(ident);hostspan=add(host)
        struct.pack_into('<6Q',head,48+i*48,ts&U64,ts>>64,*identspan,*hostspan)
    return bytes(head)
def cases():
    yield 'empty-none',[],None
    yield 'empty-host',[],'remote'
    yield 'selected-wide-first',[('z','yes',1<<64),('a','yes',0)],'yes'
    yield 'filtered-wide',[('z','no',1<<127),('b','yes',U64),('a','yes',0)],'yes'
    yield 'empty-typed-host',[('a','',1),('b','x',2)],''
    yield 'stable-duplicate',[('same','x',i) for i in range(60)]+[('a','x',7),('same','x',8),('','x',9)],None
    ids=['','a','a\x00','aa','ä','é','e\u0301','中','𐀀','😀','\uffff','z','0','A','a\u2028','\x7f']
    yield 'utf8-boundaries',[(v,'x',i) for i,v in enumerate(reversed(ids))],None
    yield 'reverse-2048',[(f'{i:05d}','yes' if i%3 else 'no',i) for i in reversed(range(2048))],None
    yield 'reverse-65536',[(f'{i:05d}','yes',i) for i in reversed(range(65536))],None
    yield 'max-bound-filtered-wide',[('a','no',1<<127)]*MAX_ROWS,'yes'
    rng=random.Random(20261224)
    for i in range(128):
        n=rng.randrange(0,160)
        host=rng.choice((None,'x','y','不存在',''))
        rows=[(rng.choice(ids)+str(rng.randrange(0,7)),rng.choice(('x','y','不存在','')),rng.choice((0,1,U64,U64+1,1<<127)) if i%4==0 else rng.randrange(0,U64+1)) for _ in range(n)]
        yield f'fuzz-{i:03d}',rows,host
def read_exact(f,n):
    raw=f.read(n)
    require(len(raw)==n,'Rust oracle truncated');return raw
def rust_observe(p,raw):
    p.stdin.write(struct.pack('<Q',len(raw)));p.stdin.write(raw);p.stdin.flush()
    n=struct.unpack('<Q',read_exact(p.stdout,8))[0]
    require(24<=n<=24+8*MAX_ROWS,'Rust oracle invalid output extent')
    return read_exact(p.stdout,n)
def run(a):
    require(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use python3 -I -B')
    require(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'ambient selected HIA profile refused')
    r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute()
    require(not out.exists() and r not in out.parents and h not in out.parents,'new external evidence directory required')
    out.mkdir(mode=0o700,parents=True)
    here=Path(__file__).resolve().parent
    own={p:p.read_bytes() for p in [Path(__file__).resolve(),here/'author.py',here/'project.pseudo',here/'reference.rs.in']}
    author=module(here/'author.py','page_projection_author')
    source,composition,section=author.derive(r,h,own[here/'project.pseudo'])
    (out/'projection.hepta').write_bytes(source);(out/'COMPOSITION.json').write_bytes(enc(composition))
    custpath=r/'hia/authoring/public_process_list_page_v1/custody.py'
    custody_mod=module(custpath,'page_projection_custody')
    custody=custody_mod.CoreCustody(h,author.CORE,out,Path(__file__),own[Path(__file__).resolve()],custpath.read_bytes())
    from tools.qualify_hia_selfhost import build_seed,compile_stage
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    compiler=author.captured(h,'examples/hia_bootstrap/selfhost.hepta')
    require(pin(compiler)['sha256']=='30381e13a4a993d78d118169f4d5b91e6a6ac1dee4dc3adacc1d59b43a69da35','current compiler source changed')
    b0,_=build_seed(out);b1,_=compile_stage(out,'B1',b0,compiler,image_format='seed-shared');b2,_=compile_stage(out,'B2',b1,compiler)
    require(b1.read_bytes()==b2.read_bytes() and pin(b2.read_bytes())['sha256']=='b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96','fresh selfhost compiler fixed point differs')
    image,receipt=compile_stage(out,'projection-selfhost',b2,source)
    native=Native.flat(image.read_bytes())
    checked=assemble_program(source)
    machine=emit_program_machine(checked,foreign_buffer_exports=(('f0',1<<20),))
    direct_path=out/'projection-direct.so';direct_receipt=compile_program_machine(machine,program=checked,output=direct_path,linker='ld')
    require(direct_receipt['foreign_buffer_exports']==[['f0',1<<20]],'original Direct ABI differs')
    direct=Native.direct(direct_path)
    ref=own[here/'reference.rs.in'];require(ref.count(b'__ORIGINAL_STATEMENTS__')==1,'oracle template anchor')
    ref=ref.replace(b'__ORIGINAL_STATEMENTS__',section);(out/'reference.rs').write_bytes(ref)
    rust=a.rustc.resolve(strict=True);version=subprocess.check_output([str(rust),'--version']).decode().strip();require(version.startswith('rustc 1.95.0 '),'wrong original Rust toolchain')
    exe=out/'reference-rust';subprocess.run([str(rust),'--edition=2024','-O',str(out/'reference.rs'),'-o',str(exe)],check=True,timeout=90)
    p=subprocess.Popen([str(exe)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    results=[];controls=[]
    try:
        for label,rows,host in cases():
            raw=frame(rows,host);expected=rust_observe(p,raw)
            status,n=struct.unpack('<2Q',expected[8:24]);require(status in (0,1),'original response status')
            work=n*16 if status==0 else 0;oc=len(expected)+13;wc=work+7
            begin=time.monotonic()
            code,body=native.call(raw,oc,wc,work)
            require(code==len(expected) and body==expected,'Selfhost original comparison '+label)
            d=False
            if max(len(raw),oc,wc)<=1<<20:
                code2,body2=direct.call(raw,oc,wc,work)
                require(code2==len(expected) and body2==expected,'Direct original comparison '+label);d=True
            results.append(dict(label=label,rows=len(rows),response_status=status,selected=n,frame=pin(raw),reply=pin(expected),selfhost=True,direct=d,elapsed=time.monotonic()-begin))
        p.stdin.close();require(p.wait(timeout=20)==0,'Rust oracle failed '+p.stderr.read().decode())
    finally:
        if p.poll() is None:p.kill();p.wait()
    small=frame([('b','yes',0),('a','yes',U64)],'yes');empty=frame([],None)
    def mutate(raw,off,value):
        x=bytearray(raw);struct.pack_into('<Q',x,off,value);return bytes(x)
    def control(label,raw,oc,wc,ret):
        for name,entry in [('selfhost',native),('direct',direct)]:
            code,body=entry.call(raw,oc,wc,0);require(code==ret and not body,'ABI '+name+' '+label)
        controls.append({'label':label,'return':ret})
    for n in range(24):control('output-header-'+str(n),empty,n,0,SMALL)
    for n in range(48):control('short-header-'+str(n),empty[:n],24,0,INVALID)
    for off,value in [(0,0),(8,MAX_ROWS+1),(8,U64),(16,2),(24,U64),(32,U64),(40,1),(64,1),(72,U64),(80,U64),(88,U64)]:
        control('mutated-field-'+str(off)+'-'+str(value),mutate(small,off,value),64,64,INVALID)
    control('absent-host-offset',mutate(empty,24,1),24,0,INVALID)
    control('truncated-first-row',small[:48+47],64,64,INVALID)
    for n in range(24,40):control('insufficient-output-'+str(n),small,n,32,SMALL)
    for n in range(32):control('insufficient-work-'+str(n),small,40,n,WORK_SMALL)
    # Exact narrow-fit and guard checks, independent original fixed result.
    expected=b'PJPSR001'+struct.pack('<4Q',0,2,1,0)
    for entry in (native,direct):
        code,body=entry.call(small,40,32,32);require(code==40 and body==expected,'exact fit permutation')
    require(all(p.read_bytes()==raw for p,raw in own.items()),'diagnostic source changed')
    require(author.git(r,'rev-parse','HEAD').decode().strip()==author.RUNTIME and not author.git(r,'status','--porcelain'),'Runtime source changed')
    recovered,proof_after,section_after=author.derive(r,h,own[here/'project.pseudo'])
    require(recovered==source and proof_after==composition and section_after==section,'author inputs changed during comparison')
    report={'schema':'hepta.runtime.private-process-list-page-projection-diagnostic.v1','runtime':author.RUNTIME,'hepta':author.CORE,'core_custody':custody.finish(),'source':pin(source),'composition':pin(enc(composition)),'original_projection':pin(section),'original_oracle':{'source':pin(ref),'binary':pin(exe.read_bytes()),'rustc':version},'compilers':{'fresh_B1_B2':pin(b2.read_bytes()),'selfhost_image':pin(image.read_bytes()),'direct_image':pin(direct_path.read_bytes()),'direct_borrowed_extent':1<<20},'counts':{'original_comparisons_selfhost':len(results),'original_comparisons_direct':sum(r['direct'] for r in results),'semantic_refusals':sum(r['response_status']!=0 for r in results),'abi_controls_each':len(controls),'exact_fit_each':1,'selfhost_calls':native.calls,'direct_calls':direct.calls},'cases':results,'abi_controls':controls,'scope':'typed row projection only; complete source owner validation, snapshot digest/token, pending/fence/lease state, full MCP and installation are separate','native_public_registration':False,'production_activated':False}
    (out/'REPORT.json').write_bytes(enc(report));print(json.dumps(report['counts'],sort_keys=True))
if __name__=='__main__':
    a=argparse.ArgumentParser()
    for n in ('runtime','hepta','output','rustc'):a.add_argument('--'+n,type=Path,required=True)
    run(a.parse_args())
