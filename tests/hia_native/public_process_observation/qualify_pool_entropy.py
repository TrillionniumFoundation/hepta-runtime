#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original ring/getrandom decisions, actual HIA, native actions and process IO."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import struct
import sys
import threading
import time
import traceback
from types import ModuleType

SUPPORT_PIN="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
PREFLIGHT_PIN="3fd9a1550d6095b291e8961ca3428218f9779dd7c05ada9c6cf147b22e49ea99"
FILES={"pool_entropy.pseudo","author_pool_entropy.py","pool_entropy_native_bridge.c","pool_entropy_native_bridge.h",
    "pool_entropy_original.py","pool_entropy_original_driver.rs","pool_entropy_cases.py","pool_entropy_test_support.c","qualify_pool_entropy.py"}
MASK=(1<<64)-1
INVALID=0xffffffff
SHORT=0xfffffffe
CALL=0xfffffff0
RESOURCE=0xfffffffc
REQUEST=int.from_bytes(b"HPERNQ01","little")
RESPONSE=int.from_bytes(b"HPERNR01","little")
EFFECT=int.from_bytes(b"HPERNX01","little")
ACK=int.from_bytes(b"HPERNA01","little")
FLAGS=["-std=c11","-O2","-fPIC","-ffreestanding","-fno-builtin","-fno-stack-protector",
    "-fno-asynchronous-unwind-tables","-fno-unwind-tables","-fno-jump-tables","-fno-tree-switch-conversion",
    "-fno-tree-loop-distribute-patterns","-fno-tree-vectorize","-fcf-protection=none","-Wall","-Wextra","-Werror"]

def digest(raw):return hashlib.sha256(raw).hexdigest()

class Anchor(ctypes.Structure):
    _fields_=[("self",ctypes.c_uint64),("magic",ctypes.c_uint64),("has",ctypes.c_uint64),("fd",ctypes.c_uint64),
        ("mutex",ctypes.c_uint32),("reserved",ctypes.c_ubyte*28)]

class Reply(ctypes.Structure):
    _fields_=[("value",ctypes.c_uint64),("error",ctypes.c_uint64),("extent",ctypes.c_uint64)]

IMAGE=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
IO=ctypes.CFUNCTYPE(ctypes.c_int,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.POINTER(Reply))
ACTION=ctypes.CFUNCTYPE(None,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64)

def wire(initial):return struct.pack("<8Q",REQUEST,len(initial),0,0,0,0,0,0)+bytes(initial)

def decoded(raw):
    q=struct.unpack_from("<8Q",raw)
    assert q[0]==RESPONSE and q[1] in (0,1) and (q[1]==0)==(q[2]==0) and not any(q[4:])
    assert len(raw)==64+q[3]
    return dict(error=q[2],bytes=list(raw[64:]))

def functions(library):
    native=library.runtime_pool_entropy_native
    native.argtypes=(ctypes.c_void_p,ctypes.POINTER(Anchor),ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
    native.restype=ctypes.c_uint64
    init=library.runtime_pool_entropy_anchor_init_native;init.argtypes=(ctypes.POINTER(Anchor),);init.restype=ctypes.c_uint64
    validate=library.runtime_pool_entropy_anchor_validate_native;validate.argtypes=(ctypes.POINTER(Anchor),);validate.restype=ctypes.c_uint64
    return native,init,validate

class Script:
    def __init__(self,case):
        self.case=case;self.cursor=0;self.events=[];self.actions=[];self.failures=[]
        self.local=threading.local()
        self.barrier=threading.Barrier(case['threads']) if case.get('threads') else None
    def io(self,kind,arg,p,n,result):
        try:
            tid=getattr(self.local,'index',0)
            if self.barrier:
                if kind==2 and n==0:
                    fallback=self.case.get('fallback',False) or self.case.get('mixed',False) and tid%2==1
                    self.barrier.wait(timeout=10)
                    value,error,seed=(-1,38,0) if fallback else (0,0,0)
                elif kind in (2,11):value,error,seed=n,0,(tid*17+7)&255
                elif kind==7:value,error,seed=1073741000+arg,0,0
                elif kind==8:value,error,seed=1,0,0
                elif kind==9:value,error,seed=0,0,0
                else:raise AssertionError(kind)
            else:
                row=self.case['steps'][self.cursor];self.cursor+=1
                assert (kind,arg,n)==(row['kind'],row['arg'],row['n']),(self.cursor,kind,arg,n,row)
                value,error,seed=row['value'],row['errno'],row['seed']
            extent=value if kind in (2,11) and 0<value<=n else 0
            if extent:ctypes.memmove(p,bytes((seed+i)&255 for i in range(extent)),extent)
            result[0]=Reply(value&MASK,error&MASK,extent)
            self.events.append(dict(kind=kind,arg=arg,n=n,value=value,errno=error,thread=tid))
            return 1
        except BaseException:
            self.failures.append(traceback.format_exc());return -1
    def action(self,*values):self.actions.append(list(values))
    def finish(self):
        assert not self.failures,self.failures
        assert self.cursor==len(self.case['steps'])

def pure(scope,image,case):
    assert not case.get('threads')
    script=Script(case);has=MASK;fd=MASK;held=False;rows=[];native_calls=0;traces=[]
    for initial in case['calls']:
        request=wire(initial)
        with scope['Guarded'](64+len(initial)) as out,scope['Guarded'](12288) as work:
            ctypes.memset(work.address,0,work.size)
            for _ in range(1024):
                value=scope['native_call'](image,request,out,work);native_calls+=1
                if value!=CALL:
                    assert value==64+len(initial),hex(value)
                    rows.append(decoded(out.read(value)));break
                frame=(ctypes.c_uint64*16).from_address(work.address+256)
                assert frame[0]==EFFECT
                kind,arg,dst,n=frame[2],frame[3],frame[8],frame[9];traces.append([kind,arg,dst,n])
                r=Reply(0,0,0)
                if kind==1:r.value=has
                elif kind==3:has=arg
                elif kind==4:r.value=fd
                elif kind==5:assert not held;held=True
                elif kind==6:assert held;held=False
                elif kind==10:assert held;fd=arg
                elif kind in (2,7,8,9,11):
                    assert script.io(kind,arg,work.address+dst if dst else None,n,ctypes.pointer(r))==1,script.failures
                else:raise AssertionError(kind)
                frame[0]=ACK;frame[10]=r.value;frame[11]=r.error;frame[12]=r.extent
            else:raise AssertionError('continuation limit')
    script.finish();assert not held
    return dict(id=case['id'],rows=rows,events=script.events),dict(calls=native_calls,effects=traces,has=has,fd=fd)

def carrier(library,scope,image,case):
    native,init,validate=functions(library);anchor=Anchor();assert init(ctypes.byref(anchor))==0
    before=bytes(anchor);assert init(ctypes.byref(anchor))==0 and bytes(anchor)==before
    script=Script(case);io=IO(script.io);action=ACTION(script.action)
    set_callbacks=library.hia_pool_entropy_test_callbacks;set_callbacks.argtypes=(IO,ACTION)
    set_callbacks(io,action)
    def invoke(initial,index=None):
        if index is not None:script.local.index=index
        source=ctypes.create_string_buffer(bytes(initial),max(1,len(initial)))
        with scope['Guarded'](64+len(initial)) as out:
            ctypes.memset(out.address,0xA5,out.size)
            value=native(image._address,ctypes.byref(anchor),ctypes.addressof(source),len(initial),out.address,out.size)
            assert value==64+len(initial),(case['id'],hex(value),script.failures)
            row=decoded(out.read(value))
            if index is not None:row['thread']=index
            return row
    if case.get('threads'):
        with ThreadPoolExecutor(max_workers=case['threads']) as executor:
            futures=[executor.submit(invoke,[0]*16,i) for i in range(case['threads'])]
            rows=[f.result(timeout=30) for f in futures]
    else:rows=[invoke(initial) for initial in case['calls']]
    script.finish();assert anchor.mutex==0 and validate(ctypes.byref(anchor))==0
    before=bytes(anchor);assert init(ctypes.byref(anchor))==0 and bytes(anchor)==before
    set_callbacks(IO(),ACTION())
    return dict(id=case['id'],rows=rows,events=script.events),dict(actions=script.actions,has=anchor.has,fd=anchor.fd,repeated_init_did_not_reset=True)

def compare(actual,expected,case):
    assert actual['id']==expected['id'] and actual['rows']==expected['rows'],(case['id'],actual,expected)
    if case.get('threads'):
        key=lambda row:tuple(row[n] for n in ('kind','arg','n','value','errno'))
        assert Counter(map(key,actual['events']))==Counter(map(key,expected['events'])),case['id']
        assert sum(e['kind']==2 and e['n']==0 for e in actual['events'])==case['threads']
        if case.get('fallback') or case.get('mixed'):
            assert sum(e['kind']==7 for e in actual['events'])==2
            assert sum(e['kind']==8 for e in actual['events'])==1
            assert sum(e['kind']==9 for e in actual['events'])==1
    else:assert actual['events']==expected['events'],(case['id'],actual,expected)

def build_carriers(args,guard,commands,support):
    tools={name:Path(shutil.which(name)).resolve(strict=True) for name in ('cc','as','ld','readelf','nm','objcopy')}
    for name,tool in tools.items():commands.run('tool-'+name,[tool,'--version'],timeout=30)
    for name in ('cc1','collect2'):
        path=commands.run('actual-'+name,[tools['cc'],'-print-prog-name='+name],timeout=30).decode().strip()
        guard.capture(Path(path).resolve(strict=True))
    sources=[args.source/'pool_entropy_native_bridge.c',args.source/'pool_entropy_test_support.c']
    for i,p in enumerate(sources):
        raw=commands.run('headers-'+str(i),[tools['cc'],'-M','-MT','hia_input','-I',args.source,p],timeout=30)
        assert raw.startswith(b'hia_input:')
        for name in shlex.split(raw.decode().replace('\\\n',' ').split(':',1)[1]):guard.capture(Path(name).resolve(strict=True))
    generated=[]
    for i in range(2):
        path=args.output/('entropy-production-'+str(i)+'.S')
        commands.run('generate-assembly-'+str(i),[tools['cc'],*FLAGS,'-S','-o',path,sources[0]],timeout=30)
        generated.append(guard.capture(path))
    assert generated[0]==generated[1]
    obj=args.output/'entropy-production.o';elf=args.output/'entropy-production.elf'
    commands.run('assemble-production',[tools['as'],'--64','-o',obj,args.output/'entropy-production-0.S'],timeout=30);guard.capture(obj)
    commands.run('link-production',[tools['ld'],'-nostdlib','-static','--no-dynamic-linker','-z','noexecstack',
        '-e','runtime_pool_entropy_native','-Ttext=0x100000','-o',elf,obj],timeout=30)
    raw=guard.capture(elf);sections=support.elf_domain(raw)
    headers=commands.run('production-headers',[tools['readelf'],'-lW',elf],timeout=30)
    relocs=commands.run('production-relocations',[tools['readelf'],'-rW',elf],timeout=30)
    dynamic=commands.run('production-dynamic',[tools['readelf'],'-dW',elf],timeout=30)
    undefined=commands.run('production-undefined',[tools['nm'],'-u',elf],timeout=30)
    assert b'INTERP' not in headers and b'RWE' not in headers and b'GNU_STACK' in headers
    assert b'There are no relocations' in relocs and b'There is no dynamic section' in dynamic and not undefined
    flat=args.output/'entropy-production.text'
    commands.run('production-text',[tools['objcopy'],'--only-section=.text','-O','binary',elf,flat],timeout=30);guard.capture(flat)
    libraries={}
    for mode in ('production','observed'):
        lib=args.output/('entropy-'+mode+'.so')
        argv=[tools['cc'],*FLAGS,'-shared','-nostdlib','-Wl,-Bsymbolic','-Wl,-z,noexecstack','-o',lib]
        argv+=([obj] if mode=='production' else ['-DHIA_POOL_ENTROPY_OBSERVED=1',*sources])
        commands.run('link-'+mode+'-library',argv,timeout=30);guard.capture(lib)
        symbols=commands.run(mode+'-library-undefined',[tools['nm'],'-u',lib],timeout=30)
        needed=commands.run(mode+'-library-dynamic',[tools['readelf'],'-dW',lib],timeout=30)
        assert not symbols and b'NEEDED' not in needed
        libraries[mode]=lib
    return libraries,dict(production_c=support.pin(guard.capture(sources[0])),generated_assembly=support.pin(generated[0]),
        generated_assembly_twice_exact=True,elf=dict(path=str(elf),**support.pin(raw)),
        text=dict(path=str(flat),**support.pin(guard.capture(flat))),allocated_sections=sections,
        production_no_interpreter_dynamic_dependency_relocation_TLS_or_writable_static=True,
        libraries={k:dict(path=str(v),**support.pin(guard.capture(v))) for k,v in libraries.items()})

def raw_controls(scope,image,library):
    rows=[];request=wire([0]*16)
    def check(label,raw,workspace=12288,capacity=80,expected=INVALID):
        with scope['Guarded'](workspace) as w,scope['Guarded'](capacity) as o:
            if workspace:ctypes.memset(w.address,0,workspace)
            if capacity:ctypes.memset(o.address,0xA5,capacity)
            value=scope['native_call'](image,bytes(raw),o,w)
            assert value==expected and o.read(capacity)==b'\xA5'*capacity,(label,hex(value))
            rows.append(dict(id=label,returned=value,output_untouched=True))
    for n in (0,1,7,8,31,63,79):check('input-'+str(n),request[:n])
    for at,v in ((0,0),(8,0),(8,4097),(8,MASK),*((i,1) for i in range(16,64,8))):
        b=bytearray(request);struct.pack_into('<Q',b,at,v);check('field-'+str(at)+'-'+str(v),b)
    check('extra-input',request+b'x')
    for n in (0,1,63):check('output-'+str(n),request,capacity=n,expected=SHORT)
    for n in (0,1,12287):check('workspace-'+str(n),request,workspace=n,expected=SHORT)
    for at,v in ((0,0),(8,0),(8,MASK),(16,99),(24,1),(32,1),(40,1),(48,1),(56,1),(64,1),(72,1),(104,1),(112,1),(120,1)):
        with scope['Guarded'](12288) as w,scope['Guarded'](80) as o:
            ctypes.memset(w.address,0,w.size);ctypes.memset(o.address,0xA5,o.size)
            assert scope['native_call'](image,request,o,w)==CALL
            frame=(ctypes.c_uint64*16).from_address(w.address+256);frame[0]=ACK;frame[10]=MASK
            ctypes.c_uint64.from_address(w.address+256+at).value=v
            value=scope['native_call'](image,request,o,w)
            assert value==INVALID and o.read(80)==b'\xA5'*80,(at,v,hex(value))
            rows.append(dict(id='ack-'+str(at)+'-'+str(v),returned=value,output_untouched=True))
    native,init,validate=functions(library);source=ctypes.create_string_buffer(b'\0'*16)
    anchor=Anchor();assert init(ctypes.byref(anchor))==0
    for value in (0x100000050,0x1000000f0,0x1fffffff0,0x1000000fc,0xffffffffffffffff):
        fake=IMAGE(lambda *unused,value=value:value)
        with scope['Guarded'](80) as o:
            ctypes.memset(o.address,0xA5,80)
            got=native(ctypes.cast(fake,ctypes.c_void_p),ctypes.byref(anchor),ctypes.addressof(source),16,o.address,80)
            assert got==INVALID and o.read(80)==b'\xA5'*80
            rows.append(dict(id='carrier-full-u64-'+hex(value),returned=got,output_untouched=True))
    for at in (0,8,36,40,48,56,63):
        other=Anchor();assert init(ctypes.byref(other))==0
        ctypes.c_ubyte.from_address(ctypes.addressof(other)+at).value^=1
        assert validate(ctypes.byref(other))==INVALID
        with scope['Guarded'](80) as o:
            ctypes.memset(o.address,0xA5,80)
            got=native(image._address,ctypes.byref(other),ctypes.addressof(source),16,o.address,80)
            assert got==INVALID and o.read(80)==b'\xA5'*80
        rows.append(dict(id='anchor-'+str(at),returned=INVALID,output_untouched=True))
    for n in (0,1,63,79):
        with scope['Guarded'](n) as o:
            if n:ctypes.memset(o.address,0xA5,n)
            before=bytes(anchor)
            got=native(image._address,ctypes.byref(anchor),ctypes.addressof(source),16,o.address,n)
            assert got==SHORT and o.read(n)==b'\xA5'*n and bytes(anchor)==before
        rows.append(dict(id='carrier-short-'+str(n),returned=SHORT,no_effects=True))
    return rows

def cleanup_controls(scope,image,library):
    native,init,validate=functions(library);rows=[]
    for phase,name,committed in ((7,'random-owned',False),(8,'urandom-pending',False),(11,'urandom-committed',True)):
        anchor=Anchor();assert init(ctypes.byref(anchor))==0
        seen=[];errors=[]
        def io(kind,arg,p,n,reply):
            if kind==2 and n==0:reply[0]=Reply(MASK,38,0);return 1
            return 0
        def action(kind,stage,value,error):
            if kind==7 and stage==1 and value<=2147483647:seen.append(value)
        def altered(s,sn,o,on,w,wn):
            try:
                if ctypes.c_uint64.from_address(w+8).value==phase and ctypes.c_uint64.from_address(w+256).value==ACK:
                    return 0x100000050
                return image._entry(s,sn,o,on,w,wn)
            except BaseException:errors.append(traceback.format_exc());return INVALID
        fi,fa,child=IO(io),ACTION(action),IMAGE(altered)
        library.hia_pool_entropy_test_callbacks(fi,fa)
        initial=ctypes.create_string_buffer(16)
        with scope['Guarded'](80) as out:
            ctypes.memset(out.address,0xA5,80)
            got=native(ctypes.cast(child,ctypes.c_void_p),ctypes.byref(anchor),ctypes.addressof(initial),16,out.address,80)
            assert got==INVALID and out.read(80)==b'\xA5'*80 and not errors
        assert anchor.mutex==0 and validate(ctypes.byref(anchor))==0 and seen
        live=[]
        for fd in set(seen):
            try:os.fstat(fd);live.append(fd)
            except OSError as e:assert e.errno==9
        assert live==([anchor.fd] if committed else []),(phase,live,anchor.fd,seen)
        if committed:os.close(anchor.fd) # Explicit final test teardown, never production cleanup.
        library.hia_pool_entropy_test_callbacks(IO(),ACTION())
        rows.append(dict(id=name,returned=got,actual_opened=seen,live_after_return=live,cache_owned=committed,
            mutex_released=True,test_teardown_closed_committed_fd=committed))
    return rows

def physical_native(argv):
    p=argparse.ArgumentParser()
    for name in ('runtime','native','library','library-sha','support'):
        p.add_argument('--'+name,required=True)
    a=p.parse_args(argv);runtime=Path(a.runtime);build=Path(a.native);library=Path(a.library)
    support_path=Path(a.support);raw=support_path.read_bytes();assert digest(raw)==SUPPORT_PIN
    support=ModuleType('entropy_physical_custody');support.__file__=str(support_path)
    exec(compile(raw,str(support_path),'exec'),support.__dict__)
    guard=support.Guard();guard.capture(support_path);guard.capture(Path(__file__).resolve(strict=True))
    assert digest(guard.capture(library))==a.library_sha
    preflight_path=runtime/'tests/hia_native/public_process_observation/preflight_native_support.py'
    raw=guard.capture(preflight_path);assert digest(raw)==PREFLIGHT_PIN
    preflight=support.module('entropy_physical_loader',preflight_path,raw);scope,_=preflight.loader(runtime,guard)
    receipt=json.loads(guard.capture(build/'CONSTRUCTION.json'));guard.capture(build/'COMPILER_ADMISSION.json')
    for row in receipt['components'].values():
        manifest=build/row['manifest'];meta=json.loads(guard.capture(manifest,row['manifest_identity']))
        guard.capture(manifest.parent/meta['image'],row['image_identity']);guard.capture(manifest.parent/meta['source'],row['source'])
    images=scope['load_images'](runtime,build);image=images['entropy'];image_bytes=ctypes.string_at(image._address,image._size)
    lib=ctypes.CDLL(str(library));native,init,validate=functions(lib);anchor=Anchor();assert init(ctypes.byref(anchor))==0
    v=json.loads(sys.stdin.buffer.read());blocked=v.get('blocked',0)
    if blocked:
        class Filter(ctypes.Structure):_fields_=[('code',ctypes.c_ushort),('jt',ctypes.c_ubyte),('jf',ctypes.c_ubyte),('k',ctypes.c_uint32)]
        class Program(ctypes.Structure):_fields_=[('length',ctypes.c_ushort),('filter',ctypes.POINTER(Filter))]
        filters=(Filter*4)(Filter(0x20,0,0,0),Filter(0x15,0,1,318),Filter(0x06,0,0,0x50000|blocked),Filter(0x06,0,0,0x7fff0000))
        program=Program(4,filters);libc=ctypes.CDLL(None,use_errno=True)
        assert libc.prctl(38,1,0,0,0)==0 and libc.prctl(22,2,ctypes.byref(program))==0
    if v.get('fd0'):os.close(0)
    os.write(2,b'HIA_ENTROPY_BEGIN\n');rows=[]
    for _ in range(2):
        initial=ctypes.create_string_buffer(16)
        with scope['Guarded'](80) as out:
            code=native(image._address,ctypes.byref(anchor),ctypes.addressof(initial),16,out.address,80)
            assert code==80
            row=decoded(out.read(80));rows.append(dict(ok=row['error']==0,bytes=row['bytes'],error=row['error']))
    os.write(2,b'HIA_ENTROPY_END\n')
    try:os.fstat(0);fd0=True
    except OSError as e:assert e.errno==9;fd0=False
    before=bytes(anchor);assert init(ctypes.byref(anchor))==0 and bytes(anchor)==before
    assert ctypes.string_at(image._address,image._size)==image_bytes
    guard.recheck();image.close()
    print(json.dumps(dict(rows=rows,fd0_open=fd0,blocked=blocked,has=anchor.has,fd=anchor.fd,
        initial_anchor_unchanged_by_repeat_init=True,inputs_terminal_reread=True)))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source','runtime','hepta','cold','ring','getrandom','support','original-build-support','rust-std','authored','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    for name,value in vars(a).items():setattr(a,name,value.absolute() if name=='output' else value.resolve(strict=True))
    a.output.mkdir(mode=0o700);tmp=a.output/'tmp';tmp.mkdir(mode=0o700);os.environ['TMPDIR']=str(tmp)
    assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
    raw=a.support.read_bytes();assert digest(raw)==SUPPORT_PIN
    support=ModuleType('entropy_qualification_support');support.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec'),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard);compiler=None;images={}
    report=dict(schema='hepta.runtime.pool-entropy-qualification.v1',status='FAIL',private_root_qualified=False,
        installed_process_entropy_anchor_wiring_qualified=False,public_pool_qualified=False,whole_runtime_qualified=False)
    started=time.monotonic()
    try:
        assert {x.name for x in a.source.iterdir()}==FILES
        guard.tree(a.source);guard.capture(a.support);guard.capture(Path(sys.executable).resolve(strict=True))
        for key in ('LD_PRELOAD','LD_LIBRARY_PATH'):assert not os.environ.get(key),key
        preflight_path=a.runtime/'tests/hia_native/public_process_observation/preflight_native_support.py'
        raw=guard.capture(preflight_path);assert digest(raw)==PREFLIGHT_PIN
        preflight=support.module('entropy_preflight',preflight_path,raw)
        closure=preflight.python_closure(a.runtime,[a.runtime/'scripts/public_hia_service_compiler.py'],guard)
        scope,loader_proof=preflight.loader(a.runtime,guard);guard.capture(a.runtime/'scripts/hia_native_loader.py')
        author=support.module('entropy_author',a.source/'author_pool_entropy.py',guard.capture(a.source/'author_pool_entropy.py'))
        for name,sha in author.RUNTIME_PINS.items():assert digest(guard.capture(a.runtime/name))==sha
        for name,sha in author.DEPENDENCY_PINS.items():
            base,relative=name.split('/',1);assert digest(guard.capture(getattr(a,base)/relative))==sha
        guard.tree(a.authored)
        compiler_module=support.module('entropy_compiler',a.runtime/'scripts/public_hia_service_compiler.py',guard.capture(a.runtime/'scripts/public_hia_service_compiler.py'))
        native=a.output/'native';native.mkdir();compiler=compiler_module.CurrentServiceCompiler(a.runtime,a.hepta,a.cold,native)
        first=author.derive(a.runtime,a.hepta,a.ring,a.getrandom);assert first==author.derive(a.runtime,a.hepta,a.ring,a.getrandom)
        authored=a.output/'authored';authored.mkdir()
        expected={author.PREFIX+s for s in ('.hepta','.pseudo','_composition.json')}
        assert {x.name for x in a.authored.iterdir()}==expected
        for suffix,raw in zip(('.hepta','_composition.json','.pseudo'),first,strict=True):
            path=authored/(author.PREFIX+suffix);path.write_bytes(raw);assert guard.capture(path)==guard.capture(a.authored/path.name)
        source=authored/(author.PREFIX+'.hepta');manifest=compiler.compile('pool-entropy',source)
        manifest_raw=guard.capture(manifest);metadata=json.loads(manifest_raw);image_path=manifest.parent/metadata['image']
        image_bytes=guard.capture(image_path);assert guard.capture(manifest.parent/metadata['source'])==first[0]
        assert metadata['source_sha256']==digest(first[0]) and metadata['image_sha256']==digest(image_bytes)
        assert json.loads(guard.capture(manifest.parent/'build.json'))['compiler_dependency']==compiler.identity
        guard.tree(manifest.parent)
        construction=dict(schema='hepta.runtime.pool-entropy-construction.v1',status='PASS',public_route_qualified=False,
            compiler_admission=support.pin(guard.capture(native/'COMPILER_ADMISSION.json')),
            components={'entropy':dict(source=support.pin(first[0]),source_path=str(source),manifest=str(manifest.relative_to(native)),
                manifest_identity=support.pin(manifest_raw),image_identity=support.pin(image_bytes))})
        support.write(native/'CONSTRUCTION.json',construction);guard.capture(native/'CONSTRUCTION.json');compiler._recheck();guard.recheck()
        images=scope['load_images'](a.runtime,native);image=images['entropy'];assert ctypes.string_at(image._address,image._size)==image_bytes
        original=support.module('entropy_original',a.source/'pool_entropy_original.py',guard.capture(a.source/'pool_entropy_original.py'))
        binary,original_proof=original.build(a,guard,commands,support)
        features=original_proof['original_selected_features']
        assert features['getrandom']['features']==[] and features['ring']['features']==['alloc','default','dev_urandom_fallback']
        libraries,carrier_proof=build_carriers(a,guard,commands,support)
        production=ctypes.CDLL(str(libraries['production']));observed=ctypes.CDLL(str(libraries['observed']))
        cases_module=support.module('entropy_cases',a.source/'pool_entropy_cases.py',guard.capture(a.source/'pool_entropy_cases.py'))
        cases=cases_module.cases();input_bytes=b''.join(json.dumps(c,separators=(',',':')).encode()+b'\n' for c in cases)
        raw=commands.run('original-getrandom-cases',[binary],body=input_bytes,timeout=30)
        expected=[json.loads(line) for line in raw.splitlines()];assert len(expected)==len(cases)
        rows=[];pure_calls=0
        for ordinal,(case,want) in enumerate(zip(cases,expected,strict=True)):
            record=dict(id=case['id'],original=want)
            if not case.get('threads'):
                got,proof=pure(scope,image,case);compare(got,want,case);record.update(hia=got,hia_proof=proof);pure_calls+=proof['calls']
            got,proof=carrier(observed,scope,image,case);compare(got,want,case);record.update(carrier=got,carrier_proof=proof)
            rows.append(record)
        raw_rows=raw_controls(scope,image,production)
        cleanup=cleanup_controls(scope,image,observed)
        physical=[]
        strace=Path(shutil.which('strace')).resolve(strict=True);commands.run('strace-version',[strace,'--version'],timeout=30)
        for ordinal,case in enumerate((dict(blocked=0,fd0=False),dict(blocked=0,fd0=True),dict(blocked=38,fd0=False),dict(blocked=1,fd0=True),dict(blocked=5,fd0=False))):
            body=json.dumps(case).encode();both={}
            for name,cmd in (('original',[binary,'--physical']),('native',[sys.executable,'-I','-B',Path(__file__),
                '--physical-native','--runtime',a.runtime,'--native',native,'--library',libraries['production'],
                '--library-sha',digest(guard.capture(libraries['production'])),'--support',a.support])):
                trace=a.output/f'physical-{ordinal}-{name}.trace'
                raw=commands.run(f'physical-{ordinal}-{name}',[strace,'-s','200','-e','trace=getrandom,openat,poll,read,close,write',
                    '-o',trace,*cmd],body=body,timeout=30)
                answer=json.loads(raw);trace_raw=guard.capture(trace)
                lines=trace_raw.splitlines()
                begin,=[i for i,l in enumerate(lines) if l.startswith(b'write(2, \"HIA_ENTROPY_BEGIN\\n\", 18)') and l.endswith(b'= 18')]
                end,=[i for i,l in enumerate(lines) if l.startswith(b'write(2, \"HIA_ENTROPY_END\\n\", 16)') and l.endswith(b'= 16')]
                assert begin<end
                selected=lines[begin+1:end];assert selected
                both[name]=dict(answer=answer,trace=commands.evidence(f'physical-{ordinal}-{name}.selected-trace',b'\n'.join(selected)+b'\n'),
                    syscalls=[line.split(b'(',1)[0].decode() for line in selected])
            assert [r['ok'] for r in both['original']['answer']['rows']]==[r['ok'] for r in both['native']['answer']['rows']]
            assert both['original']['answer']['fd0_open']==both['native']['answer']['fd0_open']
            assert both['original']['syscalls']==both['native']['syscalls'],both
            for info in both.values():assert all(len(r['bytes'])==16 for r in info['answer']['rows'])
            if case['blocked'] in (1,38):assert both['native']['answer']['has']==0 and both['native']['answer']['fd']<=2147483647
            else:assert both['native']['answer']['has']==1
            physical.append(dict(case=case,results=both,syscall_sequence_equal=True,random_values_not_required_equal=True))
        assert ctypes.string_at(image._address,image._size)==image_bytes
        compiler._recheck();support.write(a.output/'COMMANDS.json',commands.rows);guard.capture(a.output/'COMMANDS.json')
        # Every dynamically loaded file-backed object is physically bound; the
        # one admitted HIA memfd mapping is separately checked in full above.
        loaded={}
        for line in Path('/proc/self/maps').read_text().splitlines():
            fields=line.split(None,5)
            if len(fields)==6 and fields[5].startswith('/') and not fields[5].startswith('/memfd:'):
                path=Path(fields[5]);assert path.exists(),fields[5]
                resolved=path.resolve(strict=True);loaded[str(resolved)]=support.pin(guard.capture(resolved))
        guard.recheck()
        report.update(status='PASS',cases=rows,original_processes=len(rows),comparisons=len(rows),
            pure_comparisons=sum(not c.get('threads') for c in cases),pure_hia_calls=pure_calls,
            concurrent_cases=sum(bool(c.get('threads')) for c in cases),raw_controls=raw_rows,
            raw_control_count=len(raw_rows),cleanup_controls=cleanup,actual_physical_cases=physical,
            original=original_proof,construction=construction,carrier_construction=carrier_proof,
            compiler_admission=construction['compiler_admission'],selected_original_loader=loader_proof,runtime_import_closure=closure,
            actual_loaded_libraries=loaded,qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
            actual_image_before_after_exact=True,normal_author_regeneration_twice_exact=True,
            immutable_initial_and_original_partial_error_buffer=True,original_cached_fd_never_closed_by_carrier=True,
            original_getrandom_features_exact=True,actual_entropy_syscalls_qualified=True)
    except BaseException:
        report['traceback']=traceback.format_exc();report['completed_commands']=commands.rows
        raise
    finally:
        for image in images.values():image.close()
        report['elapsed_seconds']=time.monotonic()-started;support.write(a.output/'RESULT.json',report)
        print(json.dumps(dict(status=report['status'],comparisons=report.get('comparisons'),raw=report.get('raw_control_count'),elapsed=report['elapsed_seconds'])),flush=True)

if __name__=='__main__':
    if sys.argv[1:2]==['--physical-native']:physical_native(sys.argv[2:])
    else:main()
