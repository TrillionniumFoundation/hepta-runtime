#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real fixed std Command::spawn versus the normally admitted HIA carrier."""
import argparse,hashlib,json,os,stat,subprocess,sys,time,traceback
from pathlib import Path
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'

def cases():
    result=[]
    def add(label,argv,agent=b'/tmp/hia-spawn-agent',mode=1,fd0=False):
        result.append(dict(label=label,request=dict(argv=argv,agent_bytes=list(agent),mode=mode,close_stdin=fd0)))
    for mode in (1,2):
        add('version-'+str(mode),['ignored','-V'],mode=mode)
        add('configuration-'+str(mode),['ignored','-F','/dev/null','-G','example.invalid'],mode=mode)
        add('usage-'+str(mode),['ignored'],mode=mode)
        add('bad-option-'+str(mode),['ignored','-o','Missing'],mode=mode)
        add('fd0-'+str(mode),['ignored','-V'],mode=mode,fd0=True)
        add('agent-nul-'+str(mode),['ignored','-V'],agent=b'/tmp/a\0b',mode=mode)
        add('argument-nul-'+str(mode),['ignored','-V','a\0b'],mode=mode)
        add('huge-argument-'+str(mode),['ignored','-V','x'*131072],mode=mode)
        add('huge-env-'+str(mode),['ignored','-V'],agent=b'x'*131072,mode=mode)
    add('ignored-empty',['','-V'])
    add('ignored-nul',['ignored\0key','-V'])
    add('ignored-unicode',['任意 π 💾','-V'])
    add('argument-empty',['ignored','-V',''])
    add('argument-unicode',['ignored','-V','路径 π 💾'])
    add('argument-many',['ignored','-V',*['x']*128])
    add('agent-empty',['ignored','-V'],agent=b'')
    add('agent-nonutf8',['ignored','-V'],agent=b'/tmp/a\xffb\x80')
    add('agent-unicode',['ignored','-V'],agent='路径/π/💾'.encode())
    add('argument-leading-nul',['ignored','\0','-V'])
    add('argument-terminal-nul',['ignored','-V','x\0'])
    add('agent-only-nul',['ignored','-V'],agent=b'\0')
    return result

def canonical(value,original):
    assert type(value) is dict and type(value['ok']) is bool
    if value['ok']:
        assert type(value['pid']) is int and 0<value['pid']<2**31
        assert type(value['status']) is int
        assert value['cached_present'] is False and value['std_pidfd_present'] is False
        assert value['drop_before_consume'] is False
        pipes=[]
        for pipe in value['pipes']:
            if pipe is None:pipes.append(None)
            else:
                assert type(pipe) is list and len(pipe)==3 and all(type(x) is int for x in pipe)
                assert pipe[0]>=0 and pipe[1]>=0 and pipe[2]>=0
                pipes.append(pipe[1:])
        assert len(pipes)==3
        for key in ('stdout','stderr'):
            assert type(value[key]) is list and all(type(x) is int and 0<=x<=255 for x in value[key])
        return dict(ok=True,pipes=pipes,status=value['status'],stdout=value['stdout'],stderr=value['stderr'],
            cached_present=False,std_pidfd_present=False)
    assert value['panic'] is False
    error=value['raw_errno'];assert error is None or type(error) is int and 1<=error<=4095
    if original:
        assert type(value['diagnostic']) is str and type(value['error_kind']) is str
        if error is None:
            assert value['error_kind']=='InvalidInput' and value['diagnostic']=='nul byte found in provided data'
    else:
        assert value['nul'] is (error is None) and value['panic_category']==0
    return dict(ok=False,panic=False,raw_errno=error,nul=error is None)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','support','source','native-build','original-build','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    for key,value in vars(a).items():setattr(a,key,value.absolute() if key=='output' else value.resolve(strict=True))
    a.output.mkdir(mode=0o700)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    support=ModuleType('spawn_gate_support');support.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec',dont_inherit=True),support.__dict__)
    guard=support.Guard();started=time.monotonic();rows=[];processes=[]
    result=dict(schema='hia.pool-command-spawn.qualification.v1',status='FAIL',
        native_error_rendering_qualified=False,Tokio_build_child_qualified=False,Core_spawn_qualified=False,
        public_pool_qualified=False,whole_runtime_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        for path in (Path(__file__),a.support,Path(sys.executable).resolve(strict=True)):guard.capture(path)
        guard.tree(a.source)
        def report(path):
            raw=guard.capture(path);item=json.loads(raw);assert item['status']=='PASS' and item['all_inputs_terminal_reread'] is True
            for name,row in item['inputs'].items():
                f=Path(name);guard.capture(f,{k:row[k] for k in ('bytes','sha256')})
                assert guard.files[f]==row,('predecessor metadata changed',name)
            return item,dict(path=str(path),**support.pin(raw))
        nb,nbpin=report(a.native_build/'RESULT.json')
        ob,obpin=report(a.original_build/'RESULT.json')
        assert ob['source_projection']['original_std_spawn_invoked_through_as_std_mut'] is True
        assert ob['source_projection']['original_command_body_unchanged'] is True
        binary=Path(ob['binary']['path']);guard.capture(binary,{k:ob['binary'][k] for k in ('bytes','sha256')})
        for path in ('/usr/bin/ssh','/bin/sh','/etc/passwd','/etc/nsswitch.conf'):
            guard.capture(Path(path).resolve(strict=True))
        driver=a.source/'pool_command_spawn_native_driver.py';guard.capture(driver)
        def evidence(path,raw):path.write_bytes(raw);return dict(path=str(path),**support.pin(guard.capture(path)))
        allcases=cases();evidence(a.output/'CASES.json',json.dumps(allcases,sort_keys=True).encode()+b'\n')
        for index,case in enumerate(allcases):
            directory=a.output/('%03d-%s'%(index,case['label']));directory.mkdir()
            body=json.dumps(case['request'],ensure_ascii=True,sort_keys=True).encode()+b'\n'
            stdin=evidence(directory/'request.json',body);values=[]
            for domain in ('original','native'):
                argv=[str(binary)] if domain=='original' else [sys.executable,'-I','-B',str(driver),
                    '--runtime',str(a.runtime),'--build',str(a.native_build),'--support',str(a.support),
                    '--evidence',str(directory/'native-evidence.json')]
                before=time.monotonic()
                process=subprocess.run(argv,input=body,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
                row=dict(domain=domain,argv=argv,timeout_seconds=30,returncode=process.returncode,
                    elapsed_seconds=time.monotonic()-before,stdin=stdin,
                    stdout=evidence(directory/(domain+'.stdout'),process.stdout),
                    stderr=evidence(directory/(domain+'.stderr'),process.stderr))
                processes.append(row)
                assert process.returncode==0,(case['label'],domain,process.returncode,process.stderr.decode(errors='replace'))
                assert process.stderr==b'',(case['label'],domain,process.stderr)
                values.append(json.loads(process.stdout))
            nraw=guard.capture(directory/'native-evidence.json');native_evidence=json.loads(nraw)
            assert native_evidence['status']=='PASS' and native_evidence['all_inputs_terminal_reread'] is True
            for name,row in native_evidence['inputs'].items():
                guard.capture(Path(name),{k:row[k] for k in ('bytes','sha256')});assert guard.files[Path(name)]==row
            left=canonical(values[0],True);right=canonical(values[1],False)
            assert json.dumps(left,sort_keys=True,separators=(',',':'))==json.dumps(right,sort_keys=True,separators=(',',':')),(case['label'],left,right)
            row=dict(label=case['label'],request=stdin,original=values[0],native=values[1],
                canonical=left,comparison='exact typed canonical',
                native_evidence=dict(path=str(directory/'native-evidence.json'),**support.pin(nraw)))
            rows.append(row);evidence(directory/'COMPARISON.json',json.dumps(row,sort_keys=True).encode()+b'\n')
            print(json.dumps(dict(case=case['label'],status='PASS')),flush=True)
        guard.tree(a.output)
        guard.recheck()
        result.update(status='PASS',cases=rows,comparisons=len(rows),processes=processes,
            original_build=obpin,native_build=nbpin,
            real_fixed_ssh_executions=True,normal_sealed_HIA_and_production_carrier=True,
            native_transfer_take_once_consume_once_and_drop_after_consume=True,
            complete_original_errors_retained=True,raw_tagged_error_equivalence=True,
            normalization=['actual independent process pid','actual independent pipe fd number'],
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:
        result.update(traceback=traceback.format_exc(),cases=rows,processes=processes);raise
    finally:
        result['elapsed_seconds']=time.monotonic()-started;support.write(a.output/'RESULT.json',result)
        print(json.dumps(dict(status=result['status'],comparisons=len(rows),elapsed_seconds=result['elapsed_seconds'])),flush=True)

if __name__=='__main__':main()
