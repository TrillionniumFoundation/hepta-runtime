#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Fixed original identity: real syscall faults, read requests, FD 0 and frames."""
import argparse
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import selectors
import shutil
import struct
import subprocess
import sys
import time
import traceback
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
PREFLIGHT='3fd9a1550d6095b291e8961ca3428218f9779dd7c05ada9c6cf147b22e49ea99'
QUALIFIER='9b981319ce64edc571d731e9f8436fd62c759cd3d571b5d3cb3e3614030998c5'
PTRACE='c7ddcb2933baf584e25729be1cad5a86e1108a14bbc05225955ca2135452c47a'
BASE_DRIVER='6e3750b8f0fdc81c368a45423ab562e44f403a1cfe9bf9c3d6821a6d81b50c73'

def module(path,name,expected=None,guard=None):
    raw=path.read_bytes() if guard is None else guard.capture(path)
    if expected:assert hashlib.sha256(raw).hexdigest()==expected,(path,expected)
    m=ModuleType(name);m.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True),m.__dict__);return m

def initialize(a):
    support=module(a.support,'identity_syscall_support',SUPPORT)
    guard=support.Guard()
    for p in (Path(__file__),a.support,Path(sys.executable).resolve(strict=True)):guard.capture(p)
    guard.tree(a.source)
    q=module(a.qualifier,'identity_original_gate',QUALIFIER,guard)
    build,buildpin=q.bind_report(a.build/'RESULT.json',guard,support)
    pf=module(a.runtime/'tests/hia_native/public_process_observation/preflight_native_support.py',
        'identity_syscall_preflight',PREFLIGHT,guard)
    closure=pf.python_closure(a.runtime,[a.runtime/'scripts/public_hia_service_compiler.py'],guard)
    scope,loader=pf.loader(a.runtime,guard)
    images=scope['load_images'](a.runtime,a.build/'native')
    raws={n:ctypes.string_at(i._address,i._size) for n,i in images.items()}
    for n,raw in raws.items():assert support.pin(raw)==build['construction']['components'][n]['image_identity']
    table=q.Images(*(ctypes.cast(images[n]._entry,ctypes.c_void_p).value for n,_ in q.Images._fields_))
    return support,guard,q,build,buildpin,images,raws,table,dict(loader=loader,closure=closure)

def finish_images(images,raws):
    for name,image in images.items():assert ctypes.string_at(image._address,image._size)==raws[name]

def native_child(a):
    support,guard,q,build,buildpin,images,raws,table,proof=initialize(a)
    native=q.Native(Path(build['libraries'][a.native_child]['path']),table,a.fallback)
    saved=fcntl.fcntl(0,fcntl.F_DUPFD_CLOEXEC,64)
    stream=os.fdopen(saved,'rb',buffering=0)
    loaded=q.loaded_files(guard,images)
    initial=guard.identities()
    print(json.dumps(dict(ready=True,inputs=initial,loaded_files=loaded,build=buildpin)),flush=True)
    try:
        for line in stream:
            request=json.loads(line)
            if request.get('fd0',False):os.close(0)
            answer,raw,counts,trace=native.run(request['pid'],request['fixture'])
            print(json.dumps(dict(id=request['id'],fixture_root_projection=request['fixture'],result=answer,
                counters=counts,native_trace=trace,frame_identity=support.pin(raw))),flush=True)
        finish_images(images,raws)
        assert q.loaded_files(guard,images)==loaded
        guard.recheck()
        print(json.dumps(dict(closed=True,inputs=guard.identities(),all_inputs_terminal_reread=True,
            image_bytes_unchanged=True,anchor_state=native.state())),flush=True)
    finally:
        stream.close()
        for image in images.values():image.close()

class Child:
    def __init__(self,argv,commands,name):
        self.name=name;self.commands=commands;self.argv=[str(x) for x in argv]
        self.process=subprocess.Popen(self.argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
        self.streams=[];self.pending=bytearray();self.observer=None;self.closed=False
        try:
            ready=self.line(30);self.ready=json.loads(ready);assert self.ready['ready'] is True
        except BaseException:
            self.abort();raise
    def line(self,seconds):
        deadline=time.monotonic()+seconds
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout,selectors.EVENT_READ)
            while True:
                end=self.pending.find(b'\n')
                if end>=0:
                    raw=bytes(self.pending[:end+1]);del self.pending[:end+1]
                    self.streams.append(raw);return raw
                left=deadline-time.monotonic()
                if left<=0:raise TimeoutError('original 30 second child response budget expired')
                assert selector.select(left),'child response deadline'
                part=os.read(self.process.stdout.fileno(),65536)
                assert part,('child closed response stream',self.process.returncode)
                self.pending.extend(part);assert len(self.pending)<=32*1024*1024
    def call(self,request,observer):
        self.observer=observer;self.observer.start()
        body=json.dumps(request,separators=(',',':')).encode()+b'\n'
        self.commands.evidence(self.name+'.stdin',body)
        self.process.stdin.write(body);self.process.stdin.flush()
        raw=self.line(30)
        trace=self.observer.finish();self.observer=None
        return json.loads(raw),trace
    def close(self):
        if self.closed:return None
        if self.observer:self.observer.finish();self.observer=None
        self.process.stdin.close();self.process.stdin=None
        stdout,stderr=self.process.communicate(timeout=30);self.closed=True
        assert self.process.returncode==0 and stderr==b'',(self.argv,self.process.returncode,stderr)
        stdout=bytes(self.pending)+stdout;self.pending.clear()
        full=b''.join(self.streams)+stdout
        return dict(argv=self.argv,exit_code=0,stdout=self.commands.evidence(self.name+'.stdout',full),
            stderr=self.commands.evidence(self.name+'.stderr',stderr),tail=stdout)
    def abort(self):
        if self.closed:return
        errors=[]
        if self.observer:
            try:self.observer.finish()
            except BaseException:errors.append(traceback.format_exc())
            finally:self.observer=None
        try:
            if self.process.poll() is None:self.process.kill()
            stdout,stderr=self.process.communicate(timeout=30)
            self.commands.evidence(self.name+'.abort.stdout',b''.join(self.streams)+bytes(self.pending)+stdout)
            self.commands.evidence(self.name+'.abort.stderr',stderr)
        except BaseException:errors.append(traceback.format_exc())
        finally:self.closed=True
        return errors

def frame_controls(q,table,build,support,commands):
    native=q.Native(Path(build['libraries']['observed']['path']),table)
    rows=[]
    changes=[('magic',0,0),('status',8,2),('success-errno',16,5),('extension',24,2),
        ('mode-width',56,1<<16),('gid-width',64,1<<32),('nlink-width',48,1<<32),
        ('block-size-width',88,1<<32),('atime-width',112,1<<32),('mtime-width',128,1<<32),
        ('ctime-width',144,1<<32),('statx-padding-a',152,1),('statx-padding-b',160,1),
        ('statx-padding-c',168,1),('mask-width',176,1<<32),('birth-width',192,1<<32),
        ('reserved-a',200,1),('reserved-b',208,1),('reserved-c',216,1)]
    for action in (2,6):
        for name,at,value in changes:
            hits=[];errors=[]
            def hook(unused,stage,a,data,n):
                try:
                    if stage==1 and a[2]==action and not hits:
                        assert n==224
                        before=ctypes.string_at(data,n);assert struct.unpack_from('<Q',before,24)[0]==1
                        replacement=value if at in (0,8,16,24) else struct.unpack_from('<Q',before,at)[0]|value
                        ctypes.c_uint64.from_address(data+at).value=replacement
                        hits.append(dict(before=support.pin(before),after=ctypes.string_at(data,n).hex()))
                except BaseException:errors.append(traceback.format_exc())
            callback=q.OBSERVER(hook);out=q.Result();before=set(os.listdir('/proc/self/fd'))
            code=native.call(ctypes.byref(table),ctypes.byref(native.anchor),os.getpid(),ctypes.byref(out),callback,None)
            assert not errors and len(hits)==1 and code==0xffffffff,(action,name,code,errors,hits)
            assert bytes(out)==bytes(ctypes.sizeof(out)) and set(os.listdir('/proc/self/fd'))==before
            rows.append(dict(id=f'metadata-{action}-{name}',returned=int(code),hits=hits,FD_set_unchanged=True))
    for name in ('failed-file-attribute','failed-extension','failed-reserved','failed-zero-errno','failed-large-errno','fallback-extension'):
        hits=[];errors=[]
        def hook(unused,stage,a,data,n):
            try:
                if stage==1 and a[2]==2 and not hits:
                    assert n==224;raw=bytearray(ctypes.string_at(data,n))
                    if name.startswith('failed'):
                        raw[8:]=bytes(216);struct.pack_into('<QQ',raw,8,1,5)
                        at={'failed-file-attribute':32,'failed-extension':24,'failed-reserved':216,
                            'failed-zero-errno':16,'failed-large-errno':16}[name]
                        struct.pack_into('<Q',raw,at,0 if name=='failed-zero-errno' else 4096 if name=='failed-large-errno' else 1)
                    else:struct.pack_into('<Q',raw,24,0);struct.pack_into('<Q',raw,176,1)
                    ctypes.memmove(data,bytes(raw),224);hits.append(raw.hex())
            except BaseException:errors.append(traceback.format_exc())
        callback=q.OBSERVER(hook);out=q.Result();before=set(os.listdir('/proc/self/fd'))
        code=native.call(ctypes.byref(table),ctypes.byref(native.anchor),os.getpid(),ctypes.byref(out),callback,None)
        assert not errors and len(hits)==1 and code==0xffffffff,(name,code,errors)
        assert bytes(out)==bytes(ctypes.sizeof(out)) and set(os.listdir('/proc/self/fd'))==before
        rows.append(dict(id=name,returned=int(code),hits=hits,FD_set_unchanged=True))
    for action in (1,2,3,4,6,7):
        hits=[]
        def hook(unused,stage,a,data,n):
            if stage==1 and a[2]==action and not hits:
                a[5]=1;hits.append(int(a[1]))
        callback=q.OBSERVER(hook);out=q.Result();before=set(os.listdir('/proc/self/fd'))
        code=native.call(ctypes.byref(table),ctypes.byref(native.anchor),0 if action==7 else os.getpid(),ctypes.byref(out),callback,None)
        assert hits and code==0xffffffff and bytes(out)==bytes(ctypes.sizeof(out)),(action,code,hits)
        assert set(os.listdir('/proc/self/fd'))==before
        rows.append(dict(id='action-shadow-'+str(action),returned=int(code),hits=hits,FD_set_unchanged=True))
    expected=native.run(os.getpid())[0]
    for action in (2,6):
        for name in ('valid-original','valid-fallback-opaque','valid-ignored-hint-error'):
            if name=='valid-ignored-hint-error' and action!=2:continue
            hits=[];errors=[]
            def hook(unused,stage,a,data,n):
                try:
                    if stage==1 and a[2]==action and not hits:
                        assert n==224;raw=bytearray(ctypes.string_at(data,n))
                        if name=='valid-fallback-opaque':
                            struct.pack_into('<Q',raw,24,0);raw[176:200]=bytes(24);raw[152:176]=b'\xff'*24
                        elif name=='valid-ignored-hint-error':
                            raw[8:]=bytes(216);struct.pack_into('<QQ',raw,8,1,5)
                        ctypes.memmove(data,bytes(raw),224);hits.append(raw.hex())
                except BaseException:errors.append(traceback.format_exc())
            callback=q.OBSERVER(hook);out=q.Result();before=set(os.listdir('/proc/self/fd'))
            code=native.call(ctypes.byref(table),ctypes.byref(native.anchor),os.getpid(),ctypes.byref(out),callback,None)
            assert not errors and len(hits)==1 and code==0,(name,action,code,errors)
            actual=q.decode(ctypes.string_at(out.bytes,out.extent));assert q.typed_equal(actual,expected)
            assert native.free(ctypes.byref(out))==0 and bytes(out)==bytes(ctypes.sizeof(out))
            assert set(os.listdir('/proc/self/fd'))==before
            rows.append(dict(id=f'{name}-{action}',returned=int(code),hits=hits,result=actual,FD_set_unchanged=True))
    commands.evidence('metadata-and-action-controls.json',json.dumps(rows,separators=(',',':')).encode()+b'\n')
    return rows

def main(a):
    a.output.mkdir(mode=0o700);tmp=a.output/'tmp';tmp.mkdir(mode=0o700);os.environ['TMPDIR']=str(tmp)
    support,guard,q,build,buildpin,images,raws,table,proof=initialize(a)
    commands=support.Commands(a.output,guard);started=time.monotonic();active=[];target=None
    report=dict(schema='hia.pool-process-identity.syscall-controls.v1',status='FAIL',public_pool_qualified=False,
        owned_child_qualified=False,whole_runtime_qualified=False,original_allocator_abort_qualified=False)
    try:
        original,originalpin=q.bind_report(a.original/'RESULT.json',guard,support)
        binary=Path(original['binary']['path']);guard.capture(binary,{k:original['binary'][k] for k in ('bytes','sha256')})
        base=module(a.ptrace,'original_owned_child_observer',PTRACE,guard)
        observed=module(a.source/'pool_process_identity_ptrace.py','identity_syscall_selection',guard=guard)
        retained_libraries=[ctypes.CDLL(build['libraries'][name]['path']) for name in ('production','observed')]
        initial_loaded=q.loaded_files(guard,images)
        old=guard.capture(a.baseline_driver);assert support.pin(old)['sha256']==BASE_DRIVER
        projection=json.loads(guard.capture(a.source/'identity_fault_transport_projection.json'))
        transport=guard.capture(a.source/'pool_process_identity_original_driver.rs')
        assert support.pin(transport)==original['source_projection']['driver']
        n=projection['append_bytes'];assert transport[:-n].replace(projection['new'].encode(),projection['old'].encode())==old
        assert support.pin(transport)['sha256']==projection['derived_sha256']
        assert support.pin(transport[-n:])['sha256']==projection['append_sha256']
        source=a.output/'target.S';source.write_text('.text\n.global _start\n_start:\n mov $34,%eax\n syscall\n jmp _start\n.section .note.GNU-stack,"",@progbits\n');guard.capture(source)
        compiler=Path(shutil.which('cc')).resolve(strict=True)
        for tool in (compiler,Path(shutil.which('as')).resolve(strict=True),Path(shutil.which('ld')).resolve(strict=True)):guard.capture(tool)
        for name in ('cc1','collect2'):
            selected=commands.run('target-'+name,[compiler,'-print-prog-name='+name],timeout=30)
            guard.capture(Path(selected.decode().strip()).resolve(strict=True))
        executable=a.output/'target.elf'
        commands.run('target-build',[compiler,'-nostdlib','-static','-no-pie','-Wl,-e,_start','-Wl,-z,noexecstack',source,'-o',executable],timeout=30);guard.capture(executable)
        target=subprocess.Popen([b'identity\xff',b'raw\xfe',b'',b'x'*16384],executable=executable,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        assert target.poll() is None;root=Path('/proc')/str(target.pid)
        kinds=['none','fd0','open-stat-eintr','open-cmd-eintr','open-stat-eacces','open-cmd-eacces',
            'stat-hint-eio','cmd-hint-eio','read-stat-eintr','read-cmd-eintr','read-stat-eio','read-cmd-eio',
            'close-stat-eintr','close-cmd-eintr','exe-eio','exe-eintr','root-eio','root-eintr',
            'read-stat-short','read-cmd-short','read-stat-short-eio','read-cmd-short-eio','stat-hint-short','cmd-hint-short']
        specs=[dict(id=k,kind=k,pid=target.pid,root=root,fixture=False,roles=('original','production','observed')) for k in kinds]
        fixture_snapshots={}
        for identifier,kind,error_kind in (
                ('invalid-UTF8-then-read-error','read-stat-short-eio',1),
                ('invalid-UTF8-close-interrupted','close-stat-eintr',2),
                ('invalid-UTF8-unavailable-size-hint','stat-hint-eio',2)):
            for _ in range(100):
                pid=(1<<31)+secrets.randbelow(1<<31);private=Path('/tmp')/('h'+str(pid))
                try:private.mkdir(mode=0o700);break
                except FileExistsError:continue
            else:raise AssertionError('private fixture namespace unavailable')
            (private/'stat').write_bytes(b'\xffinvalid UTF-8 before the later I/O error '+b'z'*160)
            (private/'cmdline').write_bytes(b'private-fixture\0');(private/'exe').symlink_to(executable)
            fixture_snapshots[str(private)]=q.filesystem(private,guard)
            specs.append(dict(id=identifier,kind=kind,pid=pid,root=private,fixture=True,
                roles=('original','observed'),expected_error_kind=error_kind))
        rows=[];comparisons=0;native_inputs=None
        for ordinal,spec in enumerate(specs):
            kind=spec['kind'];identifier=spec['id']
            request=dict(id=identifier,pid=spec['pid'],fixture=spec['fixture'],fd0=kind=='fd0');answers={};traces={};terminals={}
            for role in spec['roles']:
                name=f'{ordinal:03d}-{role}'
                if role=='original':argv=[binary]
                else:
                    argv=[sys.executable,'-I','-B',Path(__file__),'--native-child',role,'--source',a.source,
                        '--runtime',a.runtime,'--support',a.support,'--qualifier',a.qualifier,'--build',a.build]
                child=Child(argv,commands,name);active.append(child)
                if role!='original':
                    initial=child.ready['inputs']
                    if native_inputs is None:
                        native_inputs=initial
                        for path,pin in initial.items():guard.capture(Path(path),{k:pin[k] for k in ('bytes','sha256')})
                    else:assert q.typed_equal(initial,native_inputs)
                value,trace=child.call(request,observed.create(base,child.process.pid,spec['root'],kind))
                assert value['id']==identifier and value['fixture_root_projection'] is spec['fixture']
                if 'expected_error_kind' in spec:
                    assert value['result']['ok'] is False and value['result']['error_kind']==spec['expected_error_kind']
                terminal=child.close();active.remove(child)
                if role!='original':
                    tail=json.loads(terminal.pop('tail'));assert tail['closed'] is True and tail['all_inputs_terminal_reread'] is True
                    assert q.typed_equal(tail['inputs'],native_inputs)
                    terminal['native_final']=dict(closed=True,all_inputs_terminal_reread=True,image_bytes_unchanged=tail['image_bytes_unchanged'],anchor_state=tail['anchor_state'])
                else:assert terminal.pop('tail')==b''
                expect_fault=kind not in ('none','fd0','read-stat-short','read-cmd-short')
                assert trace['injections']==int(expect_fault),(kind,role,trace)
                assert not trace['owned_identity_files_still_open'],(kind,role,trace)
                if kind=='fd0':
                    opened=[x for x in trace['syscalls'] if x['operation']=='open' and x['kernel_return']>=0]
                    assert len(opened)==2 and all(x['kernel_return']==0 for x in opened),opened
                if 'short' in kind:assert trace['read_size_controls']>0
                if role!='original':
                    assert q.typed_equal(value['result'],answers['original']),('original identity result mismatch',kind,role,value['result'],answers['original'])
                    assert q.typed_equal(observed.normalized(trace),observed.normalized(traces['original'])),('original I/O sequence mismatch',kind,role,observed.normalized(trace),observed.normalized(traces['original']))
                    comparisons+=1
                answers[role]=value['result'];traces[role]=trace;terminals[role]=terminal
                commands.evidence(name+'.syscalls.json',json.dumps(trace,separators=(',',':')).encode()+b'\n')
            rows.append(dict(id=identifier,fault=kind,request=request,answers=answers,syscalls=traces,terminal=terminals))
        for path,snapshot in fixture_snapshots.items():assert q.filesystem(Path(path),guard)==snapshot
        controls=frame_controls(q,table,build,support,commands)
        finish_images(images,raws);assert q.loaded_files(guard,images)==initial_loaded
        assert target.poll() is None;target.terminate();stdout,stderr=target.communicate(timeout=3)
        assert target.returncode==-15 and stdout==stderr==b''
        terminal=dict(pid=target.pid,returncode=target.returncode,stdout=commands.evidence('target.stdout',stdout),stderr=commands.evidence('target.stderr',stderr));target=None
        support.write(a.output/'COMMANDS.json',commands.rows);guard.capture(a.output/'COMMANDS.json')
        guard.recheck()
        report.update(status='PASS',cases=rows,case_count=len(rows),comparisons=comparisons,frame_controls=controls,
            frame_control_count=len(controls),original_report=originalpin,build_report=buildpin,source_transport=projection,
            native_child_inputs=native_inputs,target_terminal=terminal,loader=proof,
            original_syscall_and_result_sequences_equal=True,all_observers_detached=True,
            original_process_function_unchanged=True,actual_FD0_in_both_original_and_native=True,
            physical_proc_syscall_cases=len(kinds),private_error_priority_cases=len(specs)-len(kinds),
            fixture_terminal_snapshots=fixture_snapshots,
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:
        report['traceback']=traceback.format_exc();raise
    finally:
        aborts=[]
        for child in active:aborts.extend(child.abort() or [])
        if aborts:report['cleanup_errors']=aborts
        if target is not None:
            if target.poll() is None:target.kill()
            target.communicate(timeout=3)
        for image in images.values():image.close()
        report['elapsed_seconds']=time.monotonic()-started;support.write(a.output/'RESULT.json',report)
        print(json.dumps({k:report.get(k) for k in ('status','case_count','comparisons','frame_control_count','elapsed_seconds')}),flush=True)

def arguments():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source','runtime','support','qualifier','build'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--native-child',choices=('production','observed'));p.add_argument('--fallback',action='store_true')
    for name in ('original','ptrace','baseline-driver','output'):p.add_argument('--'+name,type=Path)
    a=p.parse_args()
    for name,value in vars(a).items():
        if isinstance(value,Path):setattr(a,name,value.absolute() if name=='output' else value.resolve(strict=True))
    if not a.native_child:
        for name in ('original','ptrace','baseline_driver','output'):assert getattr(a,name) is not None,name
    assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
    return a

if __name__=='__main__':
    sys.dont_write_bytecode=True
    a=arguments()
    if a.native_child:native_child(a)
    else:main(a)
