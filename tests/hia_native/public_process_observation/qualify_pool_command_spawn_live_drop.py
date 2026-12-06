#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real std fork/exec-error protocol under owned-process syscall observations."""
import argparse,hashlib,json,os,struct,sys,time,traceback
from pathlib import Path
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
BASE='5c38348e778dbc42fbfed016e08617d8868eb64012d9172a0dfdc631b9a1d5c0'

def cases():
    return [dict(label='actual-live-drop-%d-fd0-%d'%(mode,int(fd0)),rules=[],mode=mode,fd0=fd0,panic=0)
        for mode in (1,2) for fd0 in (False,True)]

def canonical_drop(value):
    assert type(value) is dict and value['ok'] is True and value['drop_before_consume'] is True
    assert type(value['pid']) is int and 0<value['pid']<2**31
    assert type(value['status']) is int and value['status']>=0
    assert value['cached_present'] is False and value['std_pidfd_present'] is False
    assert value['stdout']==[] and value['stderr']==[]
    pipes=[]
    for pipe in value['pipes']:
        if pipe is None:pipes.append(None)
        else:
            assert type(pipe) is list and len(pipe)==3 and all(type(x) is int and x>=0 for x in pipe)
            pipes.append(pipe[1:])
    assert len(pipes)==3
    return dict(ok=True,drop_before_consume=True,pipes=pipes,status=value['status'],stdout=[],stderr=[],
        cached_present=False,std_pidfd_present=False)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','support','source','base-source','native-build','original-build','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    for k,v in vars(a).items():setattr(a,k,v.absolute() if k=='output' else v.resolve(strict=True))
    a.output.mkdir(mode=0o700);raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    support=ModuleType('spawn_fault_support');support.__file__=str(a.support);exec(compile(raw,str(a.support),'exec'),support.__dict__)
    guard=support.Guard();started=time.monotonic();rows=[];processes=[]
    result=dict(schema='hia.command-spawn.live-drop-qualification.v1',status='FAIL',
        native_error_rendering_qualified=False,panic_diagnostic_rendering_qualified=False,
        Tokio_build_child_qualified=False,Core_spawn_qualified=False,public_pool_qualified=False,whole_runtime_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        for path in (Path(__file__),a.support,Path(sys.executable).resolve(strict=True)):guard.capture(path)
        guard.tree(a.source);guard.tree(a.base_source)
        path=a.base_source/'qualify_pool_command_spawn.py';raw=guard.capture(path);assert support.pin(raw)['sha256']==BASE
        base=support.module('spawn_original_base_cases',path,raw)
        path=a.source/'pool_command_spawn_syscall_observer.py';obs=support.module('spawn_owned_observer',path,guard.capture(path))
        def predecessor(path):
            raw=guard.capture(path);r=json.loads(raw);assert r['status']=='PASS' and r['all_inputs_terminal_reread'] is True
            for name,row in r['inputs'].items():
                f=Path(name);guard.capture(f,{k:row[k] for k in ('bytes','sha256')});assert guard.files[f]==row
            return r,dict(path=str(path),**support.pin(raw))
        native,npin=predecessor(a.native_build/'RESULT.json');original,opin=predecessor(a.original_build/'RESULT.json')
        binary=Path(original['binary']['path']);driver=a.base_source/'pool_command_spawn_native_driver.py'
        for f in (binary,driver,Path('/usr/bin/ssh'),Path('/bin/sh').resolve(strict=True),Path('/usr/lib/x86_64-linux-gnu/libc.so.6')):guard.capture(f)
        def evidence(path,raw):
            with path.open('xb') as stream:stream.write(raw)
            return dict(path=str(path),**support.pin(guard.capture(path)))
        def document(path,value):return evidence(path,json.dumps(value,indent=2,sort_keys=True,allow_nan=False).encode()+b'\n')
        allcases=cases();document(a.output/'CASES.json',allcases)
        for index,case in enumerate(allcases):
            directory=a.output/('%03d-%s'%(index,case['label']));directory.mkdir()
            request=dict(argv=['ignored','-V','literal argument'],agent_bytes=list(b'/tmp/hia-real-spawn-agent'),
                mode=case['mode'],close_stdin=case['fd0'],trace=True,drop_before_consume=True)
            body=json.dumps(request,sort_keys=True).encode()+b'\n';reqpin=evidence(directory/'request.json',body)
            values=[];traces=[]
            for domain in ('original','native'):
                argv=[str(binary)] if domain=='original' else [sys.executable,'-I','-B',str(driver),
                    '--runtime',str(a.runtime),'--build',str(a.native_build),'--support',str(a.support),
                    '--evidence',str(directory/'native-evidence.json')]
                observer=obs.DropObserver(argv,body,case['rules'],timeout=30)
                try:trace=observer.execute()
                finally:
                    document(directory/(domain+'-observer-partial.json'),dict(rows=observer.rows,rules=observer.rules,processes=observer.states))
                stdout=trace.pop('stdout');stderr=trace.pop('stderr')
                tracepin=document(directory/(domain+'-trace.json'),trace)
                process=dict(domain=domain,request=reqpin,trace=tracepin,
                    stdout=evidence(directory/(domain+'.stdout'),stdout),stderr=evidence(directory/(domain+'.stderr'),stderr),
                    returncode=trace['returncode'],elapsed_seconds=trace['elapsed_seconds'])
                processes.append(process)
                assert trace['status']=='PASS' and trace['all_traced_processes_terminal'] is True
                assert trace['held_exec_child_live_until_fixture_wait'] is True and trace['all_parent_pipe_ends_closed_before_fixture_wait'] is True
                assert trace['returncode']==0,(case['label'],domain,trace['returncode'],stderr)
                if not case['panic']:assert stderr==b'',(case['label'],domain,stderr)
                value=json.loads(stdout);values.append(value);traces.append(trace)
                calls=[r for r in trace['rows'] if r.get('kind')=='entry' and r.get('name')=='execve']
                expected_env=[b'LANG=C',b'PATH=/usr/bin:/bin',b'SHELL=/bin/sh',b'SSH_AUTH_SOCK=/tmp/hia-real-spawn-agent']
                expected_argv=[b'/usr/bin/ssh',b'-V',b'literal argument']
                for pos,call in enumerate(calls):
                    want=expected_argv if pos==0 else [b'/bin/sh',*expected_argv]
                    assert call['path']==want[0].hex() and call['argv']==[v.hex() for v in want]
                    assert call['env']==[v.hex() for v in expected_env]
                for call in trace['rows']:
                    if call.get('kind')=='entry' and call.get('name')=='sigpipe':
                        action=struct.unpack('<4Q',bytes.fromhex(call['action']))
                        assert action[0]==0 and action[1]==0x14000000 and action[2]>0 and action[3]==1<<12,action
            nraw=guard.capture(directory/'native-evidence.json');ne=json.loads(nraw)
            assert ne['status']=='PASS' and ne['all_inputs_terminal_reread'] is True
            for name,row in ne['inputs'].items():
                guard.capture(Path(name),{k:row[k] for k in ('bytes','sha256')});assert guard.files[Path(name)]==row
            if case['panic']:
                assert values[0]==dict(ok=False,panic=True)
                assert values[1]['ok'] is False and values[1]['panic'] is True and values[1]['panic_category']==case['panic']
                message=(directory/'original.stderr').read_bytes()
                marker={1:b'left == right',2:b'short read on the CLOEXEC pipe',3:b'the CLOEXEC pipe failed:',4:b'wait() should either return Ok or panic'}[case['panic']]
                assert marker in message and (directory/'native.stderr').read_bytes()==b''
                canonical=dict(ok=False,panic=True,category=case['panic'])
            else:
                left=canonical_drop(values[0]);right=canonical_drop(values[1])
                assert json.dumps(left,sort_keys=True,separators=(',',':'))==json.dumps(right,sort_keys=True,separators=(',',':')),(case['label'],left,right)
                canonical=left
            row=dict(label=case['label'],request=reqpin,original=values[0],native=values[1],canonical=canonical,
                native_evidence=dict(path=str(directory/'native-evidence.json'),**support.pin(nraw)))
            rows.append(row);document(directory/'COMPARISON.json',row)
            print(json.dumps(dict(case=case['label'],status='PASS')),flush=True)
        guard.tree(a.output);guard.recheck()
        result.update(status='PASS',cases=rows,comparisons=len(rows),processes=processes,
            original_build=opin,native_build=npin,all_observed_processes_own_and_terminal=True,
            actual_syscall_entry_full_kernel_evidence=True,original_full_panic_diagnostics_retained=True,
            ordinary_errors_exact_raw_tag_and_panic_domain_distinct=True,
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:
        result.update(cases=rows,processes=processes,traceback=traceback.format_exc());raise
    finally:
        result['elapsed_seconds']=time.monotonic()-started;support.write(a.output/'RESULT.json',result)
        print(json.dumps(dict(status=result['status'],comparisons=len(rows),elapsed_seconds=result['elapsed_seconds'])),flush=True)

if __name__=='__main__':main()
