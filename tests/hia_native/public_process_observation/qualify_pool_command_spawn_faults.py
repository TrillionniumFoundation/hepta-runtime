#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real std fork/exec-error protocol under owned-process syscall observations."""
import argparse,hashlib,json,os,struct,sys,time,traceback
from pathlib import Path
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
BASE='5c38348e778dbc42fbfed016e08617d8868eb64012d9172a0dfdc631b9a1d5c0'

def cases():
    rows=[]
    def fail(role,name,hit,error):return dict(role=role,name=name,hit=hit,operation='fail',errno=error)
    def add(label,rules=(),mode=1,fd0=False,panic=0):
        rows.append(dict(label=label,rules=list(rules),mode=mode,fd0=fd0,panic=panic))
    for mode in (1,2):
        add('actual-'+str(mode),mode=mode)
        add('actual-fd0-'+str(mode),mode=mode,fd0=True)
    for i in (1,2,3):add('pipe-emfile-'+str(i),[fail('parent','pipe2',i,24)])
    add('pipe-eintr',[fail('parent','pipe2',1,4)])
    for i in (1,2):add('null-emfile-'+str(i),[fail('parent','null-open',i,24)],mode=2)
    add('null-eintr-retry',[fail('parent','null-open',1,4)],mode=2)
    for name,error in (('socketpair',24),('socketpair',4),('fork',11),('fork',4)):
        add(name+'-errno-'+str(error),[fail('parent',name,1,error)])
    for i in (1,2,3):
        add('dup-error-'+str(i),[fail('child','dup2',i,9)])
        add('dup-eintr-retry-'+str(i),[fail('child','dup2',i,4)])
    add('sigpipe-error',[fail('child','sigpipe',1,22)])
    add('pdeathsig-exit127',[fail('child','prctl',1,1)])
    add('changed-parent-exit127',[dict(role='child',name='getppid',hit=1,operation='return',value='wrong-parent')])
    for error in (2,13):add('exec-errno-'+str(error),[fail('child','execve',1,error)])
    add('exec-shell-fallback',[fail('child','execve',1,8),fail('child','execve',2,2)])
    for role in ('parent','child'):
        add(role+'-close-eintr',[dict(role=role,name='close',hit=1,operation='after',actual=0,value=-4)])
    add('write-reported-short',[fail('child','execve',1,13),dict(role='child',name='write',hit=1,operation='after',actual=8,value=4)])
    add('recv-eintr-retry',[fail('parent','recvfrom',1,4)])
    add('recv-error-panic',[fail('parent','recvfrom',1,5)],panic=3)
    add('recv-short-panic',[dict(role='parent',name='recvfrom',hit=1,operation='return',value=4,bytes_hex=b'abcd'.hex())],panic=2)
    add('recv-footer-panic',[fail('child','execve',1,13),dict(role='parent',name='recvfrom',hit=1,operation='after',actual=8,value=8,bytes_hex=b'\0\0\0\rBAD!'.hex())],panic=1)
    add('wait-eintr-retry',[fail('child','execve',1,13),fail('parent','wait4',1,4)])
    add('wait-error-panic',[fail('child','execve',1,13),fail('parent','wait4',1,10)],panic=4)
    add('fd0-pipe-error',[fail('parent','pipe2',2,24)],fd0=True)
    add('fd0-null-error',[fail('parent','null-open',2,24)],mode=2,fd0=True)
    add('fd0-exec-error',[fail('child','execve',1,13)],fd0=True)
    add('child-write-error-abort',[fail('child','execve',1,13),fail('child','write',1,5)])
    fatal=[fail('child','execve',1,13),fail('child','write',1,5)]
    add('fatal-stderr-eintr',[*fatal,fail('child','write',2,4)])
    add('fatal-stderr-error',[*fatal,fail('child','write',2,5)])
    add('fatal-stderr-zero',[*fatal,dict(role='child',name='write',hit=2,operation='return',value=0)])
    short=dict(role='child',name='write',hit=2,operation='truncate',count=7)
    add('fatal-stderr-short',[*fatal,short])
    add('fatal-stderr-short-error',[*fatal,short,fail('child','write',3,5)])
    add('fatal-stderr-short-eintr',[*fatal,short,fail('child','write',3,4)])
    return rows

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','support','source','base-source','native-build','original-build','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    for k,v in vars(a).items():setattr(a,k,v.absolute() if k=='output' else v.resolve(strict=True))
    a.output.mkdir(mode=0o700);raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    support=ModuleType('spawn_fault_support');support.__file__=str(a.support);exec(compile(raw,str(a.support),'exec'),support.__dict__)
    guard=support.Guard();started=time.monotonic();rows=[];processes=[]
    result=dict(schema='hia.command-spawn.fault-qualification.v1',status='FAIL',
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
                mode=case['mode'],close_stdin=case['fd0'],trace=True)
            body=json.dumps(request,sort_keys=True).encode()+b'\n';reqpin=evidence(directory/'request.json',body)
            values=[];traces=[]
            for domain in ('original','native'):
                argv=[str(binary)] if domain=='original' else [sys.executable,'-I','-B',str(driver),
                    '--runtime',str(a.runtime),'--build',str(a.native_build),'--support',str(a.support),
                    '--evidence',str(directory/'native-evidence.json')]
                observer=obs.Observer(argv,body,case['rules'],timeout=30)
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
                left=base.canonical(values[0],True);right=base.canonical(values[1],False)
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
