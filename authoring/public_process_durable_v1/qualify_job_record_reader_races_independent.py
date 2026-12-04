#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare real filesystem races at observed syscalls of private child owners.

ptrace only pauses these newly spawned children. Ordinary syscalls continue in
the kernel; no return value or source instruction is substituted. Filesystem
mutations affect only this qualifier's new fixture directories. This is an
observer, not a replacement IO implementation.

This independent qualification has no baseline PASS prerequisite. The separate
344-case baseline job remains launch-unknown; no result from these 11 cases may
qualify or replace that operation. Inputs are admitted from physical native and
original-reference build receipts and their exact sources and artifacts.
"""
from __future__ import annotations
import argparse
import ctypes
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import signal
import stat
import struct
import time
import traceback

REGISTERS=('r15','r14','r13','r12','rbp','rbx','r11','r10','r9','r8','rax','rcx',
           'rdx','rsi','rdi','orig_rax','rip','cs','eflags','rsp','ss','fs_base',
           'gs_base','ds','es','fs','gs')
class Registers(ctypes.Structure):
    _fields_=[(name,ctypes.c_ulonglong) for name in REGISTERS]

LIBC=ctypes.CDLL(None,use_errno=True)
LIBC.ptrace.restype=ctypes.c_long
LIBC.ptrace.argtypes=(ctypes.c_uint,ctypes.c_uint,ctypes.c_void_p,ctypes.c_void_p)


def ptrace(request,pid,address=0,data=0):
    ctypes.set_errno(0)
    value=LIBC.ptrace(request,pid,ctypes.c_void_p(address),
        ctypes.c_void_p(data) if isinstance(data,int) else data)
    number=ctypes.get_errno()
    if value==-1 and number:raise OSError(number,os.strerror(number))
    return value


def string_at(pid,address):
    raw=bytearray()
    for offset in range(0,4096,8):
        word=ptrace(2,pid,address+offset)&0xffffffffffffffff
        part=word.to_bytes(8,'little')
        if b'\0' in part:
            raw.extend(part.split(b'\0',1)[0]);return bytes(raw)
        raw.extend(part)
    raise AssertionError('fixture pathname lacks its terminator')


def signed(value):
    return value if value<1<<63 else value-(1<<64)


def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()


def wait(pid,deadline):
    while time.monotonic()<deadline:
        found,status=os.waitpid(pid,os.WNOHANG)
        if found:return status
        time.sleep(0.0005)
    raise TimeoutError('private observed child exceeded 30 seconds')


def normalized_snapshot(root,identity):
    out={}
    for path in sorted(root.iterdir()):
        st=path.lstat()
        row={'type':stat.S_IFMT(st.st_mode),'mode':stat.S_IMODE(st.st_mode),
             'uid':st.st_uid,'nlink':st.st_nlink,'size':st.st_size,
             'is_original_inode':(st.st_dev,st.st_ino)==identity}
        if stat.S_ISREG(st.st_mode):row['data']=pin(path.read_bytes())
        elif stat.S_ISLNK(st.st_mode):row['target']=os.readlink(path)
        out[path.name]=row
    return out


def mutate(root,name,raw):
    path=root/'fixture.json'
    if name in ('preopen-symlink','preopen-replacement','opened-replacement','eof-replacement'):
        path.rename(root/'held-original')
        if name=='preopen-symlink':
            (root/'other.json').write_bytes(raw)
            (root/'other.json').chmod(0o600)
            path.symlink_to('other.json')
        else:
            path.write_bytes(raw);path.chmod(0o600)
    elif name=='opened-write':
        changed=raw.replace(b'"host":"test"',b'"host":"next"')
        assert len(changed)==len(raw) and changed!=raw
        path.write_bytes(changed)
    elif name=='opened-growth':
        with path.open('ab') as stream:stream.write(b' '*(4194305-len(raw)))
    elif name=='opened-hardlink':os.link(path,root/'second-name')
    elif name=='opened-mode':path.chmod(0o640)
    elif name=='eof-unlink':path.unlink()
    elif name in ('observe-only','original-atime-exclusion'):pass
    else:raise AssertionError(('unknown race',name))


def observe(argv,request,root,name,raw,output):
    target=root/'fixture.json';st=target.stat();identity=(st.st_dev,st.st_ino)
    (output/'stdin').write_bytes(request)
    infd=os.open(output/'stdin',os.O_RDONLY|os.O_CLOEXEC)
    outfd=os.open(output/'stdout',os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_CLOEXEC,0o600)
    errfd=os.open(output/'stderr',os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_CLOEXEC,0o600)
    child=os.fork()
    if child==0:
        try:
            os.dup2(infd,0);os.dup2(outfd,1);os.dup2(errfd,2)
            for fd in (infd,outfd,errfd):
                if fd>2:os.close(fd)
            ptrace(0,0)
            os.kill(os.getpid(),signal.SIGSTOP)
            os.execv(argv[0],argv)
        except BaseException:
            os._exit(127)
    for fd in (infd,outfd,errfd):os.close(fd)
    deadline=time.monotonic()+30
    events=[];applied=False;entering=True;read_target=False;last_syscall=None
    reaped=False;started=time.monotonic_ns()
    try:
        status=wait(child,deadline)
        assert os.WIFSTOPPED(status) and os.WSTOPSIG(status)==signal.SIGSTOP
        ptrace(0x4200,child,0,1|0x10|0x100000)
        ptrace(24,child)
        while True:
            status=wait(child,deadline)
            if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                reaped=True;break
            assert os.WIFSTOPPED(status)
            stop=os.WSTOPSIG(status);event=status>>16
            if stop==(signal.SIGTRAP|0x80):
                registers=Registers();ptrace(12,child,0,ctypes.byref(registers))
                number=registers.orig_rax
                if entering:
                    last_syscall=number;read_target=False
                    if number==257 and not applied and name.startswith('preopen-'):
                        selected=string_at(child,registers.rsi)
                        if selected==b'fixture.json' or selected==os.fsencode(target):
                            mutate(root,name,raw);applied=True
                            events.append({'event':'filesystem-mutation','at':'openat-entry','name':name,
                                'original_syscall':number,'observed_path':selected.decode(),'kernel_result_substituted':False})
                    if number==0 and registers.rdi>2:
                        try:
                            opened=os.stat(f'/proc/{child}/fd/{registers.rdi}')
                            read_target=(opened.st_dev,opened.st_ino)==identity
                        except FileNotFoundError:pass
                        if read_target:
                            events.append({'event':'record-read-entry','fd':registers.rdi,'requested_bytes':registers.rdx})
                            if not applied and (name.startswith('opened-') or name in ('observe-only','original-atime-exclusion')):
                                mutate(root,name,raw);applied=True
                                events.append({'event':'filesystem-mutation','at':'read-entry','name':name,
                                    'original_syscall':number,'kernel_result_substituted':False})
                    entering=False
                else:
                    assert number==last_syscall,(number,last_syscall)
                    if number==0 and read_target:
                        events.append({'event':'record-read-exit','actual_result':signed(registers.rax)})
                        if signed(registers.rax)==0 and not applied and name.startswith('eof-'):
                            mutate(root,name,raw);applied=True
                            events.append({'event':'filesystem-mutation','at':'read-eof-exit','name':name,
                                'original_syscall':number,'kernel_result_substituted':False})
                    entering=True
                ptrace(24,child)
            elif stop==signal.SIGTRAP and event==4:
                events.append({'event':'actual-exec','executable':argv[0]})
                ptrace(24,child)
            else:
                raise AssertionError(('unexpected private child stop',stop,event))
        code=os.waitstatus_to_exitcode(status)
        stdout=(output/'stdout').read_bytes();stderr=(output/'stderr').read_bytes()
        result={'argv':argv,'returncode':code,'race':name,'mutation_applied_once':applied,
                'events':events,'stdout':pin(stdout),'stderr':pin(stderr),
                'elapsed_ns':time.monotonic_ns()-started,
                'final_filesystem':normalized_snapshot(root,identity),
                'ordinary_kernel_syscalls_continued':True,'child_registers_modified':False,
                'syscall_results_substituted':False}
        (output/'observation.json').write_bytes(encode(result))
        assert code==0 and stderr==b'' and applied,result
        return stdout,result
    finally:
        if not reaped:
            try:os.kill(child,signal.SIGKILL)
            except ProcessLookupError:pass
            # Never continue a pending syscall after asking the child to die.
            try:
                while True:
                    pid,status=os.waitpid(child,0)
                    if os.WIFEXITED(status) or os.WIFSIGNALED(status):break
            except ChildProcessError:pass


def main(args):
    assert platform.system()=='Linux' and platform.machine()=='x86_64'
    root=args.runtime.resolve(strict=True)
    helper=root/'authoring/public_process_durable_v1/qualify_job_record_reader.py'
    helper_raw=helper.read_bytes()
    if pin(helper_raw)!={'bytes':14165,'sha256':'477c26bcda63cde7b132b1cdac971ace4ddd81c9525591df3468a9a404f32dd9'}:
        raise ValueError('frozen normalization source changed')
    spec=importlib.util.spec_from_file_location('_record_reader_baseline_observer',helper)
    base=importlib.util.module_from_spec(spec);spec.loader.exec_module(base)
    native=args.native.resolve(strict=True);reference=args.reference.resolve(strict=True)
    frozen={}
    def capture(path):
        path=Path(path).resolve(strict=True);raw=path.read_bytes()
        if path in frozen:assert frozen[path]==raw
        frozen[path]=raw;return raw
    capture(helper);capture(Path(__file__))
    native_build_raw=capture(native.parent/'BUILD.json')
    original_build_raw=capture(reference.parents[2]/'BUILD.json')
    native_build=json.loads(native_build_raw);original_build=json.loads(original_build_raw)
    assert pin(capture(native))=={k:native_build['binary'][k] for k in ('bytes','sha256')}
    assert pin(capture(reference))==original_build['binary']
    assert native_build['input_terminal_stable']
    assert native_build['no_interpreter_or_dynamic_dependencies']
    assert native_build['no_writable_executable_segment']
    assert original_build['all_reference_dependencies_match_original_lock']
    assert original_build['build']['returncode']==0
    for path,expected in native_build['inputs'].items():
        assert pin(capture(path))==expected,('native build input changed',path)
    for name in ('reader','valid_name','record_schema'):
        assert pin(capture(reference.parents[2]/(name+'.original.rs')))==original_build['complete_unmodified_fragments'][name]
    assert pin(capture(reference.parents[2]/'src/main.rs'))==original_build['reference_source']
    assert pin(capture(reference.parents[2]/'Cargo.lock'))==original_build['cargo_lock']
    original_paths={'jobs.rs':root/'src/mcp/runtime/jobs.rs',
        'config.rs':root/'src/mcp/runtime/config.rs',
        'schema.rs':root/'authoring/process_owner_v1/reference-record/src/original.rs',
        'Cargo.lock':root/'Cargo.lock'}
    for name,path in original_paths.items():
        assert pin(capture(path))==original_build['original_files'][name]
    # Confirm the complete extracted reader and valid-name function still occur
    # byte-for-byte in the physically read current source; no trusted status file.
    assert frozen[reference.parents[2]/'reader.original.rs'] in frozen[original_paths['jobs.rs']]
    assert frozen[reference.parents[2]/'valid_name.original.rs'] in frozen[original_paths['config.rs']]
    assert pin(capture(args.original_cases))=={
        'bytes':255985,'sha256':'eee6206a0266094de209b2a2a2bc9c14b8a8ad0fd484b56842dea3e5c12f0aff'}
    out=args.output.absolute();out.mkdir(mode=0o700,parents=True,exist_ok=False)
    value={'id':'fixture','host':'test','ssh_target':'test','unit':'unit',
        'remote_job_dir':'/fixture/job','executable':'/bin/true','args':[],
        'env_keys':[],'created_unix_ms':1,'request_fingerprint':2}
    raw=json.dumps(value,separators=(',',':')).encode()
    cases=['observe-only','original-atime-exclusion','preopen-symlink','preopen-replacement',
        'opened-replacement','opened-write','opened-growth','opened-hardlink','opened-mode',
        'eof-unlink','eof-replacement']
    report={'schema':'hepta.runtime.job-record-reader.independent-races.v1','passed':False,
        'baseline_344_qualified':False,
        'baseline_job_id':'1a242f9e0fc-e37d-b5bb',
        'baseline_status':'launch_unknown_hold',
        'baseline_replayed':False,
        'qualification_scope':'11 independent actual kernel filesystem race controls only',
        'native_build':pin(native_build_raw),'original_build':pin(original_build_raw),
        'complete_input_pins':{str(path):pin(raw) for path,raw in frozen.items()},
        'private_children_only':True,'syscall_results_substituted':False,
        'public_route_qualified':False,'cases':len(cases),'native':[], 'comparisons':[]}
    # Binary identities are retained separately from the growing capture rows.
    report['binary_identities']={'native':pin(frozen[native]),'reference':pin(frozen[reference])}
    save=lambda:(out/'RESULT.json').write_bytes(encode(report))
    save();started=time.monotonic_ns()
    try:
        captures=[]
        for label,binary in [('native',native),('reference',reference)]:
            parent=out/label;parent.mkdir(mode=0o700)
            for index,name in enumerate(cases):
                folder=parent/f'{index:02d}-{name}';folder.mkdir(mode=0o700)
                directory=folder/'records';directory.mkdir(mode=0o700)
                target=directory/'fixture.json';target.write_bytes(raw);target.chmod(0o600)
                if name=='original-atime-exclusion':os.utime(target,ns=(1,2))
                argv=[str(binary),str(directory)]
                data=base.wire('fixture') if label=='native' else b''
                if label=='reference':argv.append('fixture')
                result,observation=observe(argv,data,directory,name,raw,folder)
                if label=='native':
                    normalized=base.normalize_native(result)
                    captures.append((normalized,observation))
                    report['native'].append(observation)
                else:
                    original=json.loads(result);actual,previous=captures[index]
                    equal=original['ok']==actual['ok']
                    if equal and actual['ok']:
                        equal=actual['value']==json.loads(bytes.fromhex(original['compact_hex']))
                    assert original['ok']==(name in ('observe-only','original-atime-exclusion'))
                    assert equal and previous['final_filesystem']==observation['final_filesystem'],name
                    report['comparisons'].append({'name':name,'equal':equal,
                        'accepted':actual['ok'],'original_error':original.get('error'),
                        'native_code':actual['code'],'native_errno':actual.get('errno'),
                        'original_errno':original.get('errno'),'filesystem_equal':True})
                save()
            if label=='native':
                for index,name in enumerate(cases):
                    raw_out=(parent/f'{index:02d}-{name}'/'stdout').read_bytes()
                    assert pin(raw_out)==report['native'][index]['stdout']
                report['native_capture_closed_before_reference']=True;save()
        for path,data in frozen.items():assert path.read_bytes()==data
        report.update(passed=True,actual_native_processes=len(cases),actual_original_processes=len(cases),
            source_and_binary_terminal_stable=True,real_race_refusals=9,unchanged_positive_controls=2)
    except BaseException:
        report['failure']=traceback.format_exc();raise
    finally:
        report['elapsed_ns']=time.monotonic_ns()-started;save()
    print(json.dumps({k:report[k] for k in ('passed','cases','real_race_refusals',
        'unchanged_positive_controls','public_route_qualified')},sort_keys=True))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','native','reference','original-cases','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    main(parser.parse_args())
