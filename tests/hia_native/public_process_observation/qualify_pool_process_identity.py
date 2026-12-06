#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original process_identity versus actual HIA/raw-syscall identity execution."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import struct
import subprocess
import sys
import time
import traceback
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
PREFLIGHT='3fd9a1550d6095b291e8961ca3428218f9779dd7c05ada9c6cf147b22e49ea99'
U=ctypes.c_uint64;P=ctypes.c_void_p
class Images(ctypes.Structure):_fields_=[(n,P) for n in ('identity','metadata','error_text')]
class Map(ctypes.Structure):_fields_=[('base',P),('data',P),('mapped',U),('capacity',U)]
class Result(ctypes.Structure):
    _fields_=[('bytes',P),('extent',U),('effects',U),('reads',U),('bytes_read',U),('sha_calls',U),('current_calls',U),('live_handles',U),('allocation',Map),('self',U),('magic',U)]
OBSERVER=ctypes.CFUNCTYPE(None,P,U,ctypes.POINTER(U),P,U)
IMAGE=ctypes.CFUNCTYPE(U,P,U,P,U,P,U)

def typed_equal(a,b):
    if type(a) is not type(b):return False
    if isinstance(a,dict):return a.keys()==b.keys() and all(typed_equal(a[k],b[k]) for k in a)
    if isinstance(a,list):return len(a)==len(b) and all(typed_equal(x,y) for x,y in zip(a,b,strict=True))
    return a==b

def decode(raw):
    assert len(raw)>=128 and raw[:8]==b'HPOIR001'
    q=struct.unpack_from('<16Q',raw);assert q[1] in (0,1) and not any(q[10:])
    assert len(raw)==128+q[8]+q[9]
    if q[1]==0:
        assert not q[2] and not q[3] and not q[9] and q[5]<1<<32
        return dict(ok=True,birth=q[4],uid=q[5],dev=q[6],ino=q[7],argv=list(raw[128:]),error=None,raw_errno=None,error_kind=0)
    assert 1<=q[2]<=8 and q[9] and not any(q[4:9])
    assert (q[2]==1)==(q[3]!=0) and q[3]<=4095
    return dict(ok=False,birth=None,uid=None,dev=None,ino=None,argv=None,error=raw[128:].decode(),raw_errno=q[3] or None,error_kind=q[2])

def bind_report(path,guard,support):
    raw=guard.capture(path);report=json.loads(raw);assert report['status']=='PASS' and report['all_inputs_terminal_reread']
    for name,row in report['inputs'].items():
        p=Path(name);guard.capture(p,{k:row[k] for k in ('bytes','sha256')})
        assert guard.files[p.absolute()]==row,(name,'prior report metadata differs')
    return report,support.pin(raw)

def filesystem(root,guard):
    rows={}
    for p in [root,*sorted(root.rglob('*'))]:
        s=p.lstat();item={k:getattr(s,k) for k in ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')}
        if stat.S_ISLNK(s.st_mode):item['target']=os.readlink(p)
        elif stat.S_ISREG(s.st_mode):item['sha256']=hashlib.sha256(guard.capture(p)).hexdigest()
        else:assert stat.S_ISDIR(s.st_mode)
        rows[str(p)]=item
    return rows

class Native:
    def __init__(self,path,table,fallback=False):
        self.lib=ctypes.CDLL(str(path));self.table=table;self.anchor=(U*4)();self.trace=[];self.errors=[];self.fixture=False
        for name,args in (('identity_test_anchor_init',[P]),('identity_test_anchor_load',[P,P]),('identity_test_anchor_store',[P,U])):
            fn=getattr(self.lib,name);fn.argtypes=args;fn.restype=ctypes.c_int
        assert self.lib.identity_test_anchor_init(ctypes.byref(self.anchor))==0
        if fallback:assert self.lib.identity_test_anchor_store(ctypes.byref(self.anchor),2)==0
        self.observed='observed' in path.name
        self.call=getattr(self.lib,'runtime_pool_process_identity_'+('observed_native' if self.observed else 'native'))
        self.call.argtypes=[ctypes.POINTER(Images),P,U,ctypes.POINTER(Result)]+([OBSERVER,P] if self.observed else [])
        self.call.restype=U
        self.free=self.lib.runtime_pool_process_identity_result_free_native;self.free.argtypes=[ctypes.POINTER(Result)];self.free.restype=U
        self.callback=OBSERVER(self.observe);self.read_base=0
    def observe(self,unused,stage,action,data,n):
        try:
            a=[int(action[i]) for i in range(16)]
            row=dict(stage=int(stage),action=a)
            if stage==0 and self.fixture and a[2] in (1,6):
                raw=ctypes.string_at(data,n)
                if raw.startswith(b'/proc/'):
                    ctypes.memmove(data,b'/tmp/h',6);row['path_projection']=[raw.hex(),ctypes.string_at(data,n).hex()]
                else:assert raw.startswith(b'/tmp/h'),raw
            if stage==0 and a[2]==3:self.read_base=data
            if stage==1:
                raw=ctypes.string_at(data,n);row['reply_hex']=raw.hex()
                if a[2]==3:
                    value,extent=struct.unpack('<QQ',raw)
                    if value<1<<63:
                        assert value==extent and value<=a[9]
                        body=ctypes.string_at(self.read_base+a[8],value)
                        row['read_bytes']=dict(bytes=len(body),sha256=hashlib.sha256(body).hexdigest())
            self.trace.append(row)
        except BaseException:self.errors.append(traceback.format_exc())
    def run(self,pid,fixture=False,table=None):
        self.fixture=fixture;self.trace=[];self.errors=[];out=Result();before=set(os.listdir('/proc/self/fd'))
        args=[ctypes.byref(table or self.table),ctypes.byref(self.anchor),pid,ctypes.byref(out)]
        if self.observed:args += [self.callback,None]
        rc=int(self.call(*args));assert not self.errors,self.errors
        assert rc==0,('native refused',pid,hex(rc),self.trace[-5:])
        assert out.bytes and out.extent>=128 and not out.live_handles
        raw=ctypes.string_at(out.bytes,out.extent);counts={n:int(getattr(out,n)) for n in ('effects','reads','bytes_read')}
        assert self.free(ctypes.byref(out))==0 and bytes(out)==bytes(ctypes.sizeof(out))
        assert set(os.listdir('/proc/self/fd'))==before
        return decode(raw),raw,counts,list(self.trace)
    def state(self):
        value=U();assert self.lib.identity_test_anchor_load(ctypes.byref(self.anchor),ctypes.byref(value))==0;return value.value

def loaded_files(guard,images):
    result=[];actual=[]
    for name,image in images.items():actual.append((image._address,image._address+image._size,name))
    for line in Path('/proc/self/maps').read_text().splitlines():
        fields=line.split(maxsplit=5)
        if len(fields)<6 or not fields[5].startswith('/'):continue
        start,end=(int(v,16) for v in fields[0].split('-'));path=fields[5]
        if path.startswith('/memfd:hepta-runtime-native'):
            assert any(start<=a and b<=end for a,b,_ in actual),(line,actual)
            assert fields[1]=='r-xp',line
            continue
        assert not path.endswith(' (deleted)'),line
        p=Path(path).resolve(strict=True);guard.capture(p);result.append(str(p))
    for module in tuple(sys.modules.values()):
        file=getattr(module,'__file__',None)
        if file and Path(file).is_file():guard.capture(Path(file).resolve(strict=True))
    return sorted(set(result))

def raw_controls(scope,image,native,table,support,commands):
    Guarded=scope['Guarded'];rows=[];valid=struct.pack('<4Q',int.from_bytes(b'HPOIQ001','little'),0,0,0)
    for n in (0,1,7,31,33):
        wire=(valid+b'x')[:n]
        with Guarded(256) as out,Guarded(4096) as work:
            ctypes.memset(out.address,0xa5,256);ctypes.memset(work.address,0,4096)
            rc=scope['native_call'](image,wire,out,work);assert rc==0xffffffff and out.read(256)==b'\xa5'*256
            rows.append(dict(id='wire-length-'+str(n),returned=rc))
    for at,value in ((0,0),(8,1<<32),(8,(1<<64)-1),(16,1),(24,1)):
        wire=bytearray(valid);struct.pack_into('<Q',wire,at,value)
        with Guarded(256) as out,Guarded(4096) as work:
            ctypes.memset(out.address,0xa5,256);ctypes.memset(work.address,0,4096)
            rc=scope['native_call'](image,bytes(wire),out,work);assert rc==0xffffffff and out.read(256)==b'\xa5'*256
            rows.append(dict(id=f'wire-field-{at}-{value}',returned=rc))
    for n in (0,1,7,31):
        with Guarded(n) as out,Guarded(4096) as work:
            if n:ctypes.memset(out.address,0xa5,n)
            ctypes.memset(work.address,0,4096);rc=scope['native_call'](image,valid,out,work)
            assert rc==0xfffffffe and out.read(n)==b'\xa5'*n;rows.append(dict(id='short-output-'+str(n),returned=rc))
    for n in (0,1,4095):
        with Guarded(32) as out,Guarded(n) as work:
            if n:ctypes.memset(work.address,0,n)
            rc=scope['native_call'](image,valid,out,work)
            assert rc==0xffffffd0 and out.read(32)==b'HGRWS002'+struct.pack('<3Q',1,4096,0)
            rows.append(dict(id='grow-work-'+str(n),returned=rc))
    with Guarded(256) as out,Guarded(4096) as work:
        ctypes.memset(out.address,0xa5,256);ctypes.memset(work.address,0x5a,4096)
        rc=scope['native_call'](image,valid,out,work);assert rc==0xffffffff and out.read(256)==b'\xa5'*256
        rows.append(dict(id='invalid-state',returned=rc))
    actual={name:IMAGE(getattr(table,name)) for name,_ in Images._fields_}
    for name,point,pid in (('identity','first',os.getpid()),('identity','after-open',os.getpid()),
            ('metadata','first',os.getpid()),('error_text','first',0)):
        hits=[]
        def wrap(s,n,o,cap,w,workcap):
            result=actual[name](s,n,o,cap,w,workcap)
            corrupt=point=='first' or result==0xfffffff0 and workcap>=384 and U.from_address(w+272).value==2
            if corrupt:hits.append(int(result));return (1<<32)|result
            return result
        callback=IMAGE(wrap);chosen=Images(*(getattr(table,k) for k,_ in Images._fields_));setattr(chosen,name,ctypes.cast(callback,P).value)
        out=Result();before=set(os.listdir('/proc/self/fd'))
        rc=native.call(ctypes.byref(chosen),ctypes.byref(native.anchor),pid,ctypes.byref(out))
        assert rc==0xffffffff and hits and bytes(out)==bytes(ctypes.sizeof(out))
        assert set(os.listdir('/proc/self/fd'))==before
        rows.append(dict(id='complete-RAX-'+name+'-'+point,returned=rc,hits=hits,FD_set_unchanged=True))
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source','runtime','support','build','original','output'):parser.add_argument('--'+name,type=Path,required=True)
    a=parser.parse_args()
    for name,value in vars(a).items():setattr(a,name,value.absolute() if name=='output' else value.resolve(strict=True))
    a.output.mkdir(mode=0o700);tmp=a.output/'tmp';tmp.mkdir(mode=0o700);os.environ['TMPDIR']=str(tmp)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    support=ModuleType('process_identity_guard');support.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec',dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard);started=time.monotonic();images={};targets=[]
    report=dict(schema='hia.pool-process-identity.qualification.v1',status='FAIL',owned_child_qualified=False,
        public_pool_qualified=False,whole_runtime_qualified=False,physical_SSH_qualified=False,
        fixture_root_projection_is_not_physical_proc=True,original_allocator_abort_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        for p in (Path(__file__),a.support,Path(sys.executable).resolve(strict=True)):guard.capture(p)
        guard.tree(a.source)
        original,original_pin=bind_report(a.original/'RESULT.json',guard,support)
        build,build_pin=bind_report(a.build/'RESULT.json',guard,support)
        binary=Path(original['binary']['path']);guard.capture(binary,{k:original['binary'][k] for k in ('bytes','sha256')})
        path=a.runtime/'tests/hia_native/public_process_observation/preflight_native_support.py'
        raw=guard.capture(path);assert support.pin(raw)['sha256']==PREFLIGHT
        preflight=support.module('identity_qualification_preflight',path,raw)
        closure=preflight.python_closure(a.runtime,[a.runtime/'scripts/public_hia_service_compiler.py'],guard)
        scope,loader_proof=preflight.loader(a.runtime,guard)
        images=scope['load_images'](a.runtime,a.build/'native')
        original_images={k:ctypes.string_at(v._address,v._size) for k,v in images.items()}
        for name,raw in original_images.items():assert support.pin(raw)==build['construction']['components'][name]['image_identity']
        table=Images(*(ctypes.cast(images[name]._entry,P).value for name,_ in Images._fields_))
        libraries={name:Path(row['path']) for name,row in build['libraries'].items()}
        natives={name:Native(path,table,fallback) for name,path,fallback in
            (('production',libraries['production'],False),('observed',libraries['observed'],False),('fallback',libraries['observed'],True))}
        target_source=a.output/'target.S';target_source.write_text('.text\n.global _start\n_start:\n mov $34,%eax\n syscall\n jmp _start\n.section .note.GNU-stack,"",@progbits\n');guard.capture(target_source)
        cc=Path(shutil.which('cc')).resolve(strict=True)
        for tool in (cc,Path(shutil.which('as')).resolve(strict=True),Path(shutil.which('ld')).resolve(strict=True)):guard.capture(tool)
        for name in ('cc1','collect2'):
            tool=commands.run('target-'+name,[cc,'-print-prog-name='+name],timeout=30);guard.capture(Path(tool.decode().strip()).resolve(strict=True))
        target=a.output/'target.elf';commands.run('target-build',[cc,'-nostdlib','-static','-no-pie','-Wl,-e,_start','-Wl,-z,noexecstack',target_source,'-o',target],timeout=30);guard.capture(target)
        arguments=[[b'identity-target',b'one',b'two'],[b'identity\xff',b'',b'bad\xfe\t'],[b'identity-large']+[b'z'*16384]*64]
        physical=[]
        for index,argv in enumerate(arguments):
            child=subprocess.Popen(argv,executable=str(target),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            assert child.poll() is None;targets.append(child);physical.append(dict(id='physical-'+str(index),pid=child.pid,fixture=False))
        physical += [dict(id='missing-pid-zero',pid=0,fixture=False),dict(id='missing-pid-maximum',pid=(1<<32)-1,fixture=False)]
        case_module=support.module('identity_fixture_cases',a.source/'pool_process_identity_cases.py',guard.capture(a.source/'pool_process_identity_cases.py'))
        cases=case_module.cases();fixtures=[];fixture_snapshots={}
        for row in cases:
            for _ in range(100):
                pid=(1<<31)+secrets.randbelow(1<<31);root=Path('/tmp')/('h'+str(pid))
                try:root.mkdir(mode=0o700);break
                except FileExistsError:continue
            else:raise RuntimeError('private identity fixture namespace unavailable')
            for name in ('stat','exe','cmdline'):
                kind=row[('stat_kind' if name=='stat' else 'exe_kind' if name=='exe' else 'cmdline_kind')];path=root/name
                if kind=='missing':continue
                if kind=='directory':path.mkdir();continue
                if kind=='broken':path.symlink_to(root/'absent-target');continue
                if name=='exe':
                    if kind=='symlink':path.symlink_to(target)
                    else:path.write_bytes(b'not-executable')
                else:
                    data=row['stat' if name=='stat' else 'argv']
                    if kind=='symlink':(root/(name+'-data')).write_bytes(data);path.symlink_to(root/(name+'-data'))
                    else:path.write_bytes(data)
            fixture_snapshots[str(root)]=filesystem(root,guard)
            fixtures.append(dict(id=row['id'],pid=pid,fixture=True))
        loaded=loaded_files(guard,images)
        requests=physical+fixtures
        body=b''.join(json.dumps(r,separators=(',',':')).encode()+b'\n' for r in requests)
        output=commands.run('complete-original-process-identity',[binary],body=body,timeout=30)
        expected=[json.loads(line) for line in output.splitlines()];assert len(expected)==len(requests)
        rows=[];comparisons=0
        for ordinal,(request,row) in enumerate(zip(requests,expected,strict=True)):
            assert row['id']==request['id'] and row['fixture_root_projection'] is request['fixture']
            selected=('observed','fallback') if request['fixture'] else ('production','observed','fallback')
            answers={}
            for name in selected:
                answer,wire,counts,trace=natives[name].run(request['pid'],request['fixture'])
                assert typed_equal(answer,row['result']),(request['id'],name,answer,row['result'],trace[-5:])
                evidence=commands.evidence(f'identity-{ordinal:04d}-{name}.response',wire)
                traced=commands.evidence(f'identity-{ordinal:04d}-{name}.trace.json',json.dumps(trace,separators=(',',':')).encode()+b'\n')
                answers[name]=dict(result=answer,response=evidence,trace=traced,counters=counts,FD_set_unchanged=True)
                comparisons+=1
            rows.append(dict(request=request,original=row['result'],native=answers))
        controls=raw_controls(scope,images['identity'],natives['production'],table,support,commands)
        for path,expected in fixture_snapshots.items():assert filesystem(Path(path),guard)==expected
        cleanup=[]
        for child in targets:
            assert child.poll() is None;child.terminate();stdout,stderr=child.communicate(timeout=3)
            assert child.returncode==-15 and stdout==stderr==b''
            cleanup.append(dict(pid=child.pid,returncode=child.returncode,stdout=commands.evidence('target-'+str(child.pid)+'.stdout',stdout),stderr=commands.evidence('target-'+str(child.pid)+'.stderr',stderr)))
        targets.clear()
        for name,image in images.items():assert ctypes.string_at(image._address,image._size)==original_images[name]
        assert loaded_files(guard,images)==loaded
        support.write(a.output/'COMMANDS.json',commands.rows);assert json.loads(guard.capture(a.output/'COMMANDS.json'))==commands.rows
        guard.recheck()
        report.update(status='PASS',cases=rows,cases_count=len(rows),comparisons=comparisons,raw_controls=controls,
            raw_control_count=len(controls),physical_original_cases=len(physical),private_file_fixture_cases=len(fixtures),
            original_report=original_pin,build_report=build_pin,loaded_libraries=loaded,loader=loader_proof,compiler_import_closure=closure,
            metadata_anchor_final={n:v.state() for n,v in natives.items()},same_anchor_for_all_four_metadata_calls=True,
            all_targets_terminal=cleanup,actual_fixture_terminal_snapshots=fixture_snapshots,qualification_inputs=guard.identities(),
            all_inputs_terminal_reread=True,original_methods_complete=True,original_Rust_function_and_private_fixture_domain_separate=True)
    except BaseException:
        report['traceback']=traceback.format_exc();raise
    finally:
        for child in targets:
            if child.poll() is None:child.kill()
            try:child.communicate(timeout=3)
            except BaseException:pass
        for image in images.values():image.close()
        report['elapsed_seconds']=time.monotonic()-started;support.write(a.output/'RESULT.json',report)
        print(json.dumps({k:report.get(k) for k in ('status','cases_count','comparisons','raw_control_count','elapsed_seconds')}),flush=True)

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
