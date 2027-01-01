#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute and retain the immutable Core workflow's original formal profiles."""
from __future__ import annotations
import argparse
import copy
import json
import math
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import sysconfig
import time
import types


def _load_release_source(path):
    # -B prevents new bytecode files; it does not prevent reading an old valid .pyc.
    path=Path(path)
    if not path.is_absolute() or path.resolve(strict=True)!=path:
        raise ValueError('canonical bundle source path required')
    before=path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 0<=before.st_size<=1<<20:
        raise ValueError('bounded ordinary bundle source required')
    def identity(info):
        return tuple(getattr(info,k) for k in ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns'))
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        if identity(os.fstat(fd))!=identity(before):
            raise ValueError('bundle source changed before open')
        chunks=[];size=0
        while True:
            chunk=os.read(fd,min(1<<20,before.st_size+1-size))
            if not chunk:break
            chunks.append(chunk);size+=len(chunk)
            if size>before.st_size:raise ValueError('bundle source grew during capture')
        if size!=before.st_size or identity(os.fstat(fd))!=identity(before) or identity(path.lstat())!=identity(before):
            raise ValueError('bundle source changed during capture')
        raw=b''.join(chunks)
    finally:os.close(fd)
    result=types.ModuleType('_hia_formal_release_bundle');result.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True),result.__dict__)
    return result


release=_load_release_source(Path(__file__).absolute().with_name('hia_release_bundle.py'))
require,regular,pin,canonical,write_new=release.require,release.regular,release.pin,release.canonical,release.write_new
CONTRACT='deploy/contracts/hia-release-formal.json'
SCHEMA='hepta.runtime.release-formal-profile.v1'
PROFILES={'formal':(22,15),'counted-observed-calls':(2,20),'selected-heap-models':(3,15),
          'nested-observed-calls':(3,15),'linear-callee-observed-calls':(3,15),
          'branch-callee-observed-calls':(3,15)}
HEAD_EXPRESSION='github.event.pull_request.head.sha || github.sha'
RUNTIME_BUILD_ENV={'HEPTA_HIA_PENDING_VIEW_PROFILE':'reference','HEPTA_HIA_BUILD_CONTRACT_PROFILE':'default'}


def parse_workflow(raw):
    import yaml
    require(yaml.__version__=='6.0.3','exact PyYAML 6.0.3 parser required')
    class ClosedLoader(yaml.SafeLoader):
        yaml_implicit_resolvers=copy.deepcopy(yaml.SafeLoader.yaml_implicit_resolvers)
        def compose_node(self,parent,index):
            require(not self.check_event(yaml.AliasEvent),'workflow aliases are not supported')
            return super().compose_node(parent,index)
    for key,values in ClosedLoader.yaml_implicit_resolvers.items():
        ClosedLoader.yaml_implicit_resolvers[key]=[(tag,rx) for tag,rx in values if tag!='tag:yaml.org,2002:bool']
    ClosedLoader.add_implicit_resolver('tag:yaml.org,2002:bool',re.compile(r'^(?:true|false|True|False|TRUE|FALSE)$'),list('tTfF'))
    def mapping(loader,node):
        result={}
        for key_node,value_node in node.value:
            key=loader.construct_object(key_node,deep=True)
            require(type(key) is str and key not in result and key!='<<','duplicate or non-string workflow member')
            result[key]=loader.construct_object(value_node,deep=True)
        return result
    ClosedLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,mapping)
    result=yaml.load(raw,Loader=ClosedLoader)
    require(type(result) is dict,'workflow mapping required')
    return result


def expand(value,core_sha,runner_temp,attempt):
    require(type(value) is str,'workflow scalar string required')
    bindings={HEAD_EXPRESSION:core_sha,'runner.temp':str(runner_temp),'github.run_attempt':attempt}
    def replace(match):
        expression=match.group(1).strip()
        require(expression in bindings,'unsupported workflow expression: '+expression)
        return bindings[expression]
    result=re.sub(r'\$\{\{(.*?)\}\}',replace,value,flags=re.S)
    require('${{' not in result and '}}' not in result,'unresolved workflow expression')
    return result


def load_plan(runtime,core):
    runtime,core=Path(runtime),Path(core);selected,_=release.contract(runtime)
    contract_raw=regular(runtime/CONTRACT,65536);contract=release.decode(contract_raw)
    require(set(contract)=={'schema','core_commit','dependency','workflow','profiles','qualified_scope',
                           'receipt_authorizes_execution','full_language_formally_proved'}
            and contract['schema']=='hepta.runtime.release-formal-selection.v1'
            and contract['core_commit']==selected['core']['commit']
            and contract['dependency']=={'name':'PyYAML','version':'6.0.3'}
            and contract['receipt_authorizes_execution'] is False and contract['full_language_formally_proved'] is False
            and contract['qualified_scope']=='original selected Core profiles; original false claims retained',
            'closed current Core formal selection required')
    require(contract['profiles']=={k:{'run_steps':v[0],'timeout_minutes':v[1]} for k,v in PROFILES.items()},
            'all six original formal profiles and budgets required')
    wf=contract['workflow']
    require(set(wf)=={'path','bytes','sha256'} and wf['path']=='.github/workflows/hia-formal.yml',
            'original Core workflow path required')
    raw=regular(core/wf['path'],1<<20)
    require(pin(raw)=={k:wf[k] for k in ('bytes','sha256')},'original Core workflow bytes differ')
    value=parse_workflow(raw)
    require(set(value)=={'name','on','permissions','jobs'}
            and (value['on']==['push','pull_request','workflow_dispatch']
                 or value['on']=={'push':{'branches-ignore':['codex/hia-checked-shift-coordinator-vm39-a79e-r1']},
                                  'pull_request':None,'workflow_dispatch':None})
            and value['permissions']=={'contents':'read'} and set(value['jobs'])==set(PROFILES),
            'complete original formal workflow required')
    plans={}
    for name,job in value['jobs'].items():
        require(set(job)<= {'name','runs-on','timeout-minutes','steps'} and job['runs-on']=='ubuntu-latest'
                and type(job['timeout-minutes']) is int and job['timeout-minutes']==PROFILES[name][1],
                'original formal job platform and timeout required')
        steps=job['steps'];require(type(steps) is list and len(steps)==PROFILES[name][0]+3,'original step membership differs')
        require(steps[0]=={'uses':'actions/checkout@v4','with':{'ref':'${{ '+HEAD_EXPRESSION+' }}'}}
                and steps[1]=={'uses':'actions/setup-python@v5','with':{'python-version':'3.14'}},
                'original checkout and Python setup contract differs')
        upload=steps[-1]
        require(set(upload)=={'name','if','uses','with'} and upload['if']=='always()'
                and upload['uses']=='actions/upload-artifact@v4'
                and set(upload['with'])=={'name','if-no-files-found','retention-days','path'}
                and upload['with']['if-no-files-found']=='error' and upload['with']['retention-days']==7,
                'original evidence retention step differs')
        runs=[]
        for number,step in enumerate(steps[2:-1]):
            require(set(step)<= {'name','run','env'} and {'name','run'}<=set(step)
                    and type(step['name']) is str and type(step['run']) is str and step['run'],
                    'unconditional original run step required')
            env=step.get('env',{})
            require(type(env) is dict and all(re.fullmatch('[A-Z][A-Z0-9_]*',k) and type(v) is str for k,v in env.items()),
                    'original step environment mapping required')
            expand(step['run'],selected['core']['commit'],Path('/original-runner-temp'),'1')
            for v in env.values():expand(v,selected['core']['commit'],Path('/original-runner-temp'),'1')
            runs.append({'index':number,'name':step['name'],'run':step['run'],'env':env})
        roots=[];kinds={}
        for path in upload['with']['path'].splitlines():
            require(path.startswith('${{ runner.temp }}/'),'retained output must be below original runner temp')
            relative=path[len('${{ runner.temp }}/'):].rstrip('/')
            require(relative and all(p not in ('','.','..') for p in relative.split('/'))
                    and not any(c in relative for c in '*?[]$\\'),'closed original evidence path required')
            roots.append(relative)
            kinds[relative]='directory' if path.endswith('/') else 'file'
        require(len(roots)==len(set(roots)) and roots,'unique original proof output roots required')
        expand(upload['with']['name'],selected['core']['commit'],Path('/original-runner-temp'),'1')
        plans[name]={'name':name,'timeout_minutes':job['timeout-minutes'],'steps':runs,'output_roots':roots,
                     'output_kinds':kinds,
                     'original_artifact_name':upload['with']['name']}
    return {'contract':contract,'contract_raw':contract_raw,'workflow_raw':raw,'profiles':plans}


def setup_python_library_environment(original):
    # The selected setup-python action adds this one directory on Linux.  Its
    # presence is not permission to search another installation or append paths.
    value=original.get('LD_LIBRARY_PATH')
    if not value:return
    require(type(value) is str and len(value)<=4096 and ':' not in value,
            'single selected setup-python library directory required')
    require(sys.platform=='linux' and sys.version_info[:2]==(3,14),
            'selected Linux Python 3.14 library environment required')
    cache=original.get('RUNNER_TOOL_CACHE');location=original.get('pythonLocation')
    require(type(cache) is str and type(location) is str and cache and location
            and len(cache)<=4096 and len(location)<=4096,
            'setup-python tool cache and installation selection required')
    cache,location=Path(cache),Path(location)
    require(cache.is_absolute() and cache.resolve(strict=True)==cache and cache.is_dir(),
            'canonical setup-python tool cache required')
    version='.'.join(str(part) for part in sys.version_info[:3])
    expected=cache/'Python'/version/'x64'
    require(location==expected and location.resolve(strict=True)==location and location.is_dir()
            and Path(sys.prefix)==location and Path(sys.base_prefix)==location,
            'setup-python installation must be the running original interpreter')
    library=location/'lib'
    require(value==str(library) and library.resolve(strict=True)==library and library.is_dir()
            and sysconfig.get_config_var('LIBDIR')==str(library),
            'setup-python library must equal the running interpreter LIBDIR')
    executable=Path(sys.executable).resolve(strict=True)
    require(executable==location/'bin'/'python3.14' and executable.is_file()
            and os.access(executable,os.X_OK),
            'original interpreter must be inside the selected setup-python installation')


def step_environment(original,step,core_sha,runner_temp,attempt):
    for key in ('BASH_ENV','ENV','PYTHONHOME','PYTHONPATH'):
        require(not original.get(key),'undeclared formal environment override: '+key)
    for key,value in original.items():
        require(not key.startswith('LD_') or key=='LD_LIBRARY_PATH' or not value,
                'undeclared formal loader override: '+key)
    setup_python_library_environment(original)
    selected=dict(original)
    for key in list(selected):
        if key.startswith(('HIA_','HEPTA_')):
            require(key in RUNTIME_BUILD_ENV and selected[key]==RUNTIME_BUILD_ENV[key],
                    'undeclared inherited HIA profile: '+key)
            del selected[key]
    selected['RUNNER_TEMP']=str(runner_temp)
    additions={k:expand(v,core_sha,runner_temp,attempt) for k,v in step['env'].items()}
    selected.update(additions)
    return selected,additions


def artifact_name(profile,context):
    require(profile in PROFILES,'unknown formal profile')
    return 'hia-release-formal-'+profile+'-'+context['runtime_commit']+'-'+context['run_id']+'-'+context['run_attempt']


def relative_files(root):
    root=Path(root)
    require(root.is_absolute() and root.resolve(strict=True)==root and root.is_dir(),'canonical evidence directory required')
    result={}
    def walk(directory,relative=''):
        before=directory.lstat()
        require(stat.S_ISDIR(before.st_mode),'ordinary evidence directory required')
        names=sorted(p.name for p in directory.iterdir())
        for name in names:
            require(name not in ('','.','..') and '/' not in name,'ordinary evidence name required')
            path=directory/name;rel=relative+'/'+name if relative else name;info=path.lstat()
            require(not stat.S_ISLNK(info.st_mode),'symbolic proof evidence refused')
            if stat.S_ISDIR(info.st_mode):walk(path,rel)
            else:
                data=regular(path)
                require(rel not in result,'duplicate evidence member')
                result[rel]={**pin(data),'mode':format(stat.S_IMODE(info.st_mode),'04o')}
        require(release.identity(directory.lstat())==release.identity(before)
                and sorted(p.name for p in directory.iterdir())==names,'evidence directory changed during capture')
    walk(root);return result


def retain_outputs(temp,output,roots,strict,kinds):
    retained=[];missing=[]
    for relative in roots:
        source=temp/relative
        if not source.exists():
            missing.append(relative);continue
        require(not source.is_symlink(),'original proof output symlink refused')
        require(source.is_dir()==(kinds[relative]=='directory'),'original proof output kind differs')
        if source.is_dir():
            members=relative_files(source)
            require(members,'original proof output directory is empty')
            for name,row in members.items():
                data=regular(source/name);require(pin(data)=={k:row[k] for k in ('bytes','sha256')},'proof output changed')
                target=output/'proof'/relative/name;target.parent.mkdir(parents=True,exist_ok=True)
                write_new(target,data,int(row['mode'],8))
            require(relative_files(source)==members,'original proof output changed while retaining')
        else:
            data=regular(source);target=output/'proof'/relative;target.parent.mkdir(parents=True,exist_ok=True)
            write_new(target,data,stat.S_IMODE(source.stat().st_mode))
        retained.append(relative)
    require(not strict or not missing,'missing original formal output: '+repr(missing))
    return {'retained':retained,'missing':missing}


def _replace_receipt(output,value):
    path=output/'.receipt.next'
    write_new(path,canonical(value))
    os.replace(path,output/'receipt.json')


def execute_step(step,core,output,env,core_sha,temp,attempt,deadline):
    number=format(step['index'],'03d')
    script_name='steps/'+number+'.sh';stdout_name='logs/'+number+'.stdout';stderr_name='logs/'+number+'.stderr'
    script=expand(step['run'],core_sha,temp,attempt).encode()
    additions={k:expand(v,core_sha,temp,attempt) for k,v in step['env'].items()}
    write_new(output/script_name,script)
    row={'index':step['index'],'name':step['name'],'run':pin(script),'env':additions,
         'script':script_name,'stdout':stdout_name,'stderr':stderr_name,
         'returncode':None,'elapsed_seconds':None,'interrupted':False,'error':None,
         'leader_reaped':False,'group_remaining':None,'observed_echild':False,'owner':None}
    started=time.monotonic();owner=None;out_fd=err_fd=None
    try:
        out_fd=os.open(output/stdout_name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        err_fd=os.open(output/stderr_name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        require(deadline>time.monotonic(),'original formal profile deadline exhausted before dispatch')
        (output/'owners').mkdir(exist_ok=True)
        paths={name:'owners/'+number+suffix for name,suffix in
               (('request','.request.json'),('receipt','.json'),('stdout','.stdout'),('stderr','.stderr'))}
        implementation=Path(__file__).absolute().with_name('hia_release_formal_owner.py')
        implementation_raw=regular(implementation)
        def stream(fd):
            s=os.fstat(fd)
            return {'fd':fd,'dev':s.st_dev,'ino':s.st_ino,'mode':s.st_mode,'size':s.st_size,'nlink':s.st_nlink}
        request={'schema':'hepta.runtime.release-formal-step-owner.v1',
            'command':['/usr/bin/bash','-e',str(output/script_name)],'cwd':str(core),
            'script':{'path':str(output/script_name),**pin(script)},
            'streams':{'stdout':stream(out_fd),'stderr':stream(err_fd)},'parent_pid':os.getpid(),
            'started_ns':time.monotonic_ns(),'deadline_ns':int(deadline*1e9),'cleanup_seconds':3,
            'implementation':{'path':str(implementation),**pin(implementation_raw)},
            'receipt_path':str(output/paths['receipt'])}
        request_raw=canonical(request);write_new(output/paths['request'],request_raw)
        with (output/paths['stdout']).open('xb') as owner_out,(output/paths['stderr']).open('xb') as owner_err:
            owner=subprocess.Popen([sys.executable,'-I','-B',str(implementation),
                '--request',str(output/paths['request']),'--request-sha256',pin(request_raw)['sha256']],
                cwd=core,env=env,stdin=subprocess.DEVNULL,stdout=owner_out,stderr=owner_err,
                pass_fds=(out_fd,err_fd),start_new_session=True)
            row['owner']={**paths,'supervisor_pid':owner.pid,'supervisor_returncode':None,
                          'request_pin':pin(request_raw),'receipt_pin':None}
            try:owner.wait(timeout=max(0.001,deadline-time.monotonic())+5)
            except BaseException as exc:
                row['interrupted']=True;row['error']=type(exc).__name__+': '+str(exc)
                # The dedicated owner must retain custody while it cleans its children.
                owner.send_signal(signal.SIGTERM)
                try:owner.wait(timeout=5)
                except subprocess.TimeoutExpired:raise ValueError('formal owner cleanup remains unconfirmed')
        row['owner']['supervisor_returncode']=owner.returncode
        raw=regular(output/paths['receipt'],4<<20);result=release.decode(raw)
        require(result['schema']==request['schema'] and result['request_sha256']==pin(request_raw)['sha256']
                and result['supervisor_pid']==owner.pid and result['parent_pid']==os.getpid()
                and result['implementation']==request['implementation'] and result['script']==request['script']
                and result['deadline_ns']==request['deadline_ns'] and result['cleanup_seconds']==3
                and regular(implementation)==implementation_raw
                and regular(output/paths['request'])==request_raw,'original formal owner binding differs')
        row['owner']['receipt_pin']=pin(raw);row['returncode']=result['returncode']
        row['leader_reaped']=result['cleanup']['leader_reaped']
        row['observed_echild']=result['cleanup']['observed_echild']
        row['group_remaining']=False if result['cleanup']['complete'] and result['cleanup']['remaining_direct_children']==[] else None
        row['interrupted']=row['interrupted'] or result['timed_out'] or bool(result['interrupted_signals'])
        if (owner.returncode!=0 or result['status']!='OWNED_FORMAL_STEP_COMPLETED'
                or result['event_overflow'] or result['owner_error'] is not None
                or result['cleanup']['errors'] or result['cleanup']['deadline_exceeded']
                or regular(output/paths['stdout']) or regular(output/paths['stderr'])):
            row['error']=row['error'] or 'original formal owner refused: '+result['status']
    except BaseException as exc:
        row['error']=type(exc).__name__+': '+str(exc)
    finally:
        for fd in (out_fd,err_fd):
            if fd is not None:
                try:os.fsync(fd)
                finally:os.close(fd)
        row['elapsed_seconds']=time.monotonic()-started
    return row


def run_profile(runtime,core,expected_runtime,profile,output):
    runtime,core,output=map(Path,(runtime,core,output))
    require(sys.version_info[:2]==(3,14) and sys.platform=='linux' and os.uname().machine=='x86_64',
            'original Python 3.14 Linux x86-64 execution environment required')
    context=release.workflow_context(expected_runtime)
    require(profile in PROFILES,'selected original formal profile required')
    selected=load_plan(runtime,core);plan=selected['profiles'][profile]
    temp=Path(os.environ.get('RUNNER_TEMP',''))
    require(temp.is_absolute() and temp.resolve(strict=True)==temp and temp.is_dir(),'original canonical RUNNER_TEMP required')
    require(output.is_absolute() and not output.exists() and output.parent.resolve(strict=True)==output.parent
            and output.is_relative_to(temp)
            and all(not output.is_relative_to(p) for p in (runtime,core)), 'fresh external formal evidence directory required')
    require(all(not (temp/p).exists() and not (temp/p).is_symlink() for p in plan['output_roots']),
            'original proof outputs must be absent before this execution')
    started=time.monotonic();deadline=started+plan['timeout_minutes']*60
    output.mkdir(mode=0o700);(output/'steps').mkdir();(output/'logs').mkdir()
    report={'schema':SCHEMA,'profile':profile,'status':'RUNNING','workflow':context,
            'formal_selection':pin(selected['contract_raw']),'core_workflow':pin(selected['workflow_raw']),
            'source_before':None,'source_after':None,'source_summary':None,
            'runner_temp':str(temp),'evidence_directory':str(output),
            'timeout_minutes':plan['timeout_minutes'],'steps':[],'output_roots':plan['output_roots'],
            'retention':None,'files':{},'elapsed_seconds':None,'interrupted_signals':[],
            'receipt_authorizes_execution':False,'full_language_formally_proved':False,'error':None}
    _replace_receipt(output,report)
    write_new(output/'original-workflow.yml',selected['workflow_raw'])
    write_new(output/'selection.json',selected['contract_raw'])
    previous={}
    def interrupted(signum,frame):
        report['interrupted_signals'].append(signum)
        raise InterruptedError('original formal release interrupted by signal '+str(signum))
    try:
        for sig in (signal.SIGTERM,signal.SIGINT):
            previous[sig]=signal.getsignal(sig);signal.signal(sig,interrupted)
        before=release.snapshot(runtime,core,expected_runtime);before_raw=canonical(before)
        write_new(output/'source-before.json',before_raw);report['source_before']=pin(before_raw)
        report['source_summary']={k:{n:v[n] for n in ('commit','tree')} for k,v in before['sources'].items()}
        _replace_receipt(output,report)
        for step in plan['steps']:
            env,_=step_environment(os.environ,step,selected['contract']['core_commit'],temp,context['run_attempt'])
            row=execute_step(step,core,output,env,selected['contract']['core_commit'],temp,context['run_attempt'],deadline)
            report['steps'].append(row);_replace_receipt(output,report)
            require(row['returncode']==0 and not row['interrupted'] and row['error'] is None
                    and row['leader_reaped'] and row['group_remaining'] is False and row['observed_echild'] is True,
                    'original formal run step did not complete: '+step['name'])
            require(time.monotonic()<=deadline,'original formal profile deadline exhausted')
        after=release.snapshot(runtime,core,expected_runtime);after_raw=canonical(after)
        write_new(output/'source-after.json',after_raw);report['source_after']=pin(after_raw)
        require(after==before,'complete source changed during original formal execution')
        report['retention']=retain_outputs(temp,output,plan['output_roots'],True,plan['output_kinds'])
        require(release.snapshot(runtime,core,expected_runtime)==before,'source changed while retaining original proofs')
        require(load_plan(runtime,core)['workflow_raw']==selected['workflow_raw']
                and regular(runtime/CONTRACT)==selected['contract_raw'],'formal selection changed during execution')
        require(time.monotonic()<=deadline,'original formal profile deadline exhausted while retaining evidence')
        report['status']='PASS'
    except BaseException as exc:
        report['status']='FAILED';report['error']=type(exc).__name__+': '+str(exc)
        if report['retention'] is None:
            try:report['retention']=retain_outputs(temp,output,plan['output_roots'],False,plan['output_kinds'])
            except BaseException as retained:
                report['retention']={'error':type(retained).__name__+': '+str(retained)}
    finally:
        for sig,handler in previous.items():signal.signal(sig,handler)
        report['files']={k:v for k,v in relative_files(output).items() if k!='receipt.json'}
        report['elapsed_seconds']=time.monotonic()-started
        if report['status']=='PASS' and time.monotonic()>deadline:
            report['status']='FAILED';report['error']='original formal profile deadline exhausted while sealing evidence'
        _replace_receipt(output,report)
        # The complete final receipt serialization and atomic replacement spend
        # the same profile deadline as the original commands and retained files.
        sealed_at=time.monotonic()
        if report['status']=='PASS' and sealed_at>deadline:
            report['status']='FAILED'
            report['error']='original formal profile deadline exhausted during final receipt publication'
            report['elapsed_seconds']=sealed_at-started
            _replace_receipt(output,report)
    require(report['status']=='PASS','original formal profile refused: '+str(report['error']))
    return report


def elapsed(value,maximum):
    return type(value) in (int,float) and math.isfinite(value) and 0<=value<=maximum


def original_path(value):
    require(type(value) is str and value.startswith('/') and '\0' not in value
            and str(Path(value))==value and all(p not in ('.','..') for p in Path(value).parts),
            'canonical original runner path required')
    return Path(value)


def admit_owner(row,directory,source,original_output,profile_seconds):
    owner=row['owner'];number=format(row['index'],'03d')
    names={key:'owners/'+number+suffix for key,suffix in
           (('request','.request.json'),('receipt','.json'),('stdout','.stdout'),('stderr','.stderr'))}
    require(type(owner) is dict and set(owner)==set(names)|{'supervisor_pid','supervisor_returncode','request_pin','receipt_pin'}
            and all(owner[k]==v for k,v in names.items()) and type(owner['supervisor_pid']) is int
            and owner['supervisor_pid']>0 and type(owner['supervisor_returncode']) is int
            and owner['supervisor_returncode']==0,'original reaped formal supervisor required')
    request_raw=regular(directory/names['request'],262144);request=release.decode(request_raw)
    raw=regular(directory/names['receipt'],4<<20);result=release.decode(raw)
    require(pin(request_raw)==owner['request_pin'] and pin(raw)==owner['receipt_pin'],'original owner records differ')
    require(set(request)=={'schema','command','cwd','script','streams','parent_pid','started_ns','deadline_ns',
                          'cleanup_seconds','implementation','receipt_path'},
            'closed owner request required; inherited environment is not retained')
    script_path=str(original_output/row['script'])
    require(request['schema']=='hepta.runtime.release-formal-step-owner.v1'
            and request['command']==['/usr/bin/bash','-e',script_path]
            and request['script']=={'path':script_path,**row['run']}
            and request['receipt_path']==str(original_output/names['receipt'])
            and request['cleanup_seconds']==3
            and all(type(request[k]) is int and request[k]>0 for k in ('parent_pid','started_ns','deadline_ns'))
            and 0<request['deadline_ns']-request['started_ns']<=profile_seconds*1000000000,
            'fixed original command, absolute profile deadline and cleanup required')
    original_path(request['cwd']);implementation=request['implementation']
    selected=next(r for r in source['sources']['runtime']['files'] if r['path']=='scripts/hia_release_formal_owner.py')
    require(set(implementation)=={'path','bytes','sha256'}
            and {k:implementation[k] for k in ('bytes','sha256')}=={k:selected[k] for k in ('bytes','sha256')},
            'owner implementation must be in the same complete Runtime source')
    original_path(implementation['path'])
    streams=request['streams']
    require(type(streams) is dict and set(streams)=={'stdout','stderr'},'both original owner streams required')
    for item in streams.values():
        require(type(item) is dict and set(item)=={'fd','dev','ino','mode','size','nlink'}
                and all(type(v) is int for v in item.values()) and item['fd']>=3
                and item['dev']>=0 and item['ino']>0 and item['mode']==(stat.S_IFREG|0o600)
                and item['size']==0 and item['nlink']==1,'original empty private stream descriptor required')
    require(streams['stdout']['fd']!=streams['stderr']['fd'],'distinct original streams required')
    require(set(result)=={'schema','status','supervisor_pid','parent_pid','qualification_pid','qualification_started',
        'returncode','exit_observed_before_deadline','timed_out','interrupted_signals','subreaper_enabled','events',
        'event_overflow','direct_and_adopted_children','owner_error','historical_descendant_inventory_complete',
        'receipt_authorizes_execution','cleanup','request_sha256','implementation','script','deadline_ns','cleanup_seconds'},
        'closed original owner result required')
    require(result['schema']==request['schema'] and result['request_sha256']==pin(request_raw)['sha256']
            and result['supervisor_pid']==owner['supervisor_pid'] and result['parent_pid']==request['parent_pid']
            and result['implementation']==implementation and result['script']==request['script']
            and result['deadline_ns']==request['deadline_ns'] and result['cleanup_seconds']==3
            and result['status']=='OWNED_FORMAL_STEP_COMPLETED' and type(result['returncode']) is int
            and result['returncode']==0 and result['qualification_started'] is True
            and result['exit_observed_before_deadline'] is True and result['timed_out'] is False
            and result['interrupted_signals']==[] and result['subreaper_enabled'] is True
            and result['event_overflow'] is False and result['owner_error'] is None
            and result['historical_descendant_inventory_complete'] is False
            and result['receipt_authorizes_execution'] is False,'completed original child owner required')
    cleanup=result['cleanup']
    require(set(cleanup)=={'complete','observed_echild','leader_reaped','deadline_exceeded','errors','remaining_direct_children','elapsed_ns'}
            and cleanup['complete'] is True and cleanup['observed_echild'] is True and cleanup['leader_reaped'] is True
            and cleanup['deadline_exceeded'] is False and cleanup['errors']==[] and cleanup['remaining_direct_children']==[]
            and type(cleanup['elapsed_ns']) is int and 0<=cleanup['elapsed_ns']<=3000000000,
            'original adopted-descendant cleanup and kernel ECHILD required')
    require(regular(directory/names['stdout'])==regular(directory/names['stderr'])==b'',
            'unexpected original owner output')
    observed=result['direct_and_adopted_children'];events=result['events']
    require(type(observed) is list and 0<len(observed)<=4096
            and type(events) is list and 0<len(events)<=16384,'bounded original owner observations required')
    keys=set()
    for child in observed:
        require(type(child) is dict and set(child)=={'pid','ppid','pgid','sid','start_ticks'}
                and all(type(v) is int and v>0 for v in child.values())
                and child['ppid']==owner['supervisor_pid'],'original direct or adopted child identity required')
        key=(child['pid'],child['start_ticks'])
        require(key not in keys,'duplicate child identity');keys.add(key)
    leader=result['qualification_pid']
    require(type(leader) is int and leader>0 and any(child['pid']==leader for child in observed),
            'original qualification leader observation required')
    reaped=set();exited=False;started=False
    allowed={'qualification_started':{'pid'},
             'qualification_exit_observed':{'pid','si_code','si_status'},
             'owned_child_observed':{'pid','ppid','pgid','sid','start_ticks'},
             'owned_child_sigkill':{'pid','start_ticks'},
             'owned_child_reaped':{'pid','start_ticks','returncode'}}
    for event in events:
        require(type(event) is dict,'original owner event must be an object')
        kind=event.get('kind')
        require(kind in allowed and set(event)==allowed[kind]|{'kind','monotonic_ns'}
                and type(event['monotonic_ns']) is int
                and request['started_ns']<=event['monotonic_ns']<=request['deadline_ns']+3000000000,
                'closed original owner event required')
        if kind=='qualification_started':started=started or event['pid']==leader
        if kind=='qualification_exit_observed':
            exited=exited or (event['pid']==leader and event['si_code']==os.CLD_EXITED and event['si_status']==0)
        if kind=='owned_child_reaped':
            key=(event['pid'],event['start_ticks'])
            require(key in keys and key not in reaped and type(event['returncode']) is int,'unique original child reap required')
            reaped.add(key)
            require(event['pid']!=leader or event['returncode']==0,'original successful leader reap required')
    require(started and exited and reaped==keys,'every observed original child must be reaped')
    return set(names.values())




def admit_profile(selected,profile,directory,source,context):
    directory=Path(directory);plan=selected['profiles'][profile]
    before_files=relative_files(directory)
    raw=regular(directory/'receipt.json',32<<20);report=release.decode(raw)
    expected_fields={'schema','profile','status','workflow','formal_selection','core_workflow',
        'source_before','source_after','source_summary','runner_temp','evidence_directory',
        'timeout_minutes','steps','output_roots','retention','files','elapsed_seconds',
        'interrupted_signals','receipt_authorizes_execution','full_language_formally_proved','error'}
    require(set(report)==expected_fields and report['schema']==SCHEMA and report['profile']==profile
            and report['status']=='PASS' and report['workflow']==context and report['error'] is None
            and report['interrupted_signals']==[] and report['receipt_authorizes_execution'] is False
            and report['full_language_formally_proved'] is False,
            'successful original formal profile from the same release run and attempt required')
    require(report['formal_selection']==pin(selected['contract_raw'])
            and report['core_workflow']==pin(selected['workflow_raw'])
            and regular(directory/'selection.json')==selected['contract_raw']
            and regular(directory/'original-workflow.yml')==selected['workflow_raw'],
            'original formal selection and workflow bytes required')
    require(report['timeout_minutes']==plan['timeout_minutes']
            and elapsed(report['elapsed_seconds'],plan['timeout_minutes']*60),
            'original formal profile time limit required')
    source_raw=regular(directory/'source-before.json',16<<20)
    require(release.decode(source_raw)==source and regular(directory/'source-after.json',16<<20)==source_raw
            and report['source_before']==report['source_after']==pin(source_raw)
            and report['source_summary']=={k:{n:v[n] for n in ('commit','tree')} for k,v in source['sources'].items()},
            'complete original before and after source must equal the current release build')
    temp=original_path(report['runner_temp']);original_output=original_path(report['evidence_directory'])
    require(original_output!=temp and original_output.is_relative_to(temp),'original evidence must be inside runner temp')
    require(report['output_roots']==plan['output_roots']
            and report['retention']=={'retained':plan['output_roots'],'missing':[]},
            'complete original proof output membership required')
    files=report['files']
    require(type(files) is dict and set(files)==set(before_files)-{'receipt.json'},
            'closed complete formal evidence file set required')
    for name,row in files.items():
        require(type(row) is dict and set(row)=={'bytes','sha256','mode'}
                and type(row['bytes']) is int and row['bytes']>=0
                and type(row['sha256']) is str and re.fullmatch('[0-9a-f]{64}',row['sha256'])
                and type(row['mode']) is str and re.fullmatch('0[0-7]{3}',row['mode'])
                and all(row[k]==before_files[name][k] for k in ('bytes','sha256')),
                'formal file differs from its original bytes and mode record: '+name)
    require(type(report['steps']) is list and len(report['steps'])==len(plan['steps']),
            'every original run step is required')
    fixed={'original-workflow.yml','selection.json','source-before.json','source-after.json'}
    total=0.0
    fields={'index','name','run','env','script','stdout','stderr','returncode','elapsed_seconds',
            'interrupted','error','leader_reaped','group_remaining','observed_echild','owner'}
    for step,row in zip(plan['steps'],report['steps']):
        number=format(step['index'],'03d')
        script='steps/'+number+'.sh';stdout='logs/'+number+'.stdout';stderr='logs/'+number+'.stderr'
        wanted=expand(step['run'],selected['contract']['core_commit'],temp,context['run_attempt']).encode()
        additions={k:expand(v,selected['contract']['core_commit'],temp,context['run_attempt']) for k,v in step['env'].items()}
        require(type(row) is dict and set(row)==fields and type(row['index']) is int
                and row['index']==step['index'] and row['name']==step['name']
                and row['run']==pin(wanted) and row['env']==additions
                and row['script']==script and row['stdout']==stdout and row['stderr']==stderr
                and type(row['returncode']) is int and row['returncode']==0
                and row['interrupted'] is False and row['error'] is None
                and row['leader_reaped'] is True and row['group_remaining'] is False
                and row['observed_echild'] is True
                and elapsed(row['elapsed_seconds'],report['elapsed_seconds']),
                'original command, environment and completed owner result required')
        require(regular(directory/script)==wanted,'original run body differs')
        fixed.update((script,stdout,stderr))
        fixed.update(admit_owner(row,directory,source,original_output,plan['timeout_minutes']*60))
        total+=row['elapsed_seconds']
    require(total<=report['elapsed_seconds'],'formal step durations exceed original profile elapsed time')
    proof=set(files)-fixed
    require(fixed<=set(files) and proof,'original formal logs and proof outputs required')
    accounted=set()
    for root in plan['output_roots']:
        prefix='proof/'+root
        matching={name for name in proof if name.startswith(prefix+'/')} if plan['output_kinds'][root]=='directory' else {prefix}&proof
        require(matching,'missing original proof root: '+root)
        require(not accounted&matching,'overlapping proof roots refused')
        accounted.update(matching)
    require(accounted==proof,'unexpected proof member outside original upload roots')
    require(relative_files(directory)==before_files and regular(directory/'receipt.json',32<<20)==raw,
            'formal evidence changed during admission')
    return {'artifact':artifact_name(profile,context),'receipt':pin(raw),
            'files':{**files,'receipt.json':{**pin(raw),'mode':'0600'}},
            'original_artifact_name':expand(plan['original_artifact_name'],selected['contract']['core_commit'],temp,context['run_attempt']),
            'original_run_steps':len(plan['steps']),'timeout_minutes':plan['timeout_minutes'],
            'elapsed_seconds':report['elapsed_seconds'],'status':'PASS'}


def admit_all(runtime,core,expected_runtime,directory,source):
    runtime,core,directory=map(Path,(runtime,core,directory))
    context=release.workflow_context(expected_runtime)
    require(release.snapshot(runtime,core,expected_runtime)==source,'current source differs from the release build')
    selected=load_plan(runtime,core)
    require(directory.is_absolute() and directory.resolve(strict=True)==directory and directory.is_dir(),
            'canonical transferred formal artifact root required')
    wanted={artifact_name(profile,context) for profile in PROFILES}
    require({p.name for p in directory.iterdir()}==wanted
            and all(p.is_dir() and not p.is_symlink() for p in directory.iterdir()),
            'all six unique original artifacts from the same release run and attempt required')
    profiles={}
    for profile in PROFILES:
        profiles[profile]=admit_profile(selected,profile,directory/artifact_name(profile,context),source,context)
    require(release.snapshot(runtime,core,expected_runtime)==source
            and regular(runtime/CONTRACT)==selected['contract_raw']
            and regular(core/selected['contract']['workflow']['path'])==selected['workflow_raw']
            and {p.name for p in directory.iterdir()}==wanted,
            'source or formal selection changed during admission')
    return {'schema':'hepta.runtime.release-formal-admission.v1','workflow':context,
            'selection':pin(selected['contract_raw']),'core_workflow':pin(selected['workflow_raw']),
            'source':pin(canonical(source)),'profiles':profiles,
            'qualified_scope':selected['contract']['qualified_scope'],
            'receipt_authorizes_execution':False,'full_language_formally_proved':False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('plan','run','admit'))
    parser.add_argument('--runtime',type=Path,required=True)
    parser.add_argument('--core',type=Path,required=True)
    parser.add_argument('--expected-runtime',required=True)
    parser.add_argument('--profile',choices=tuple(PROFILES))
    parser.add_argument('--output',type=Path)
    parser.add_argument('--evidence',type=Path)
    parser.add_argument('--source-before',type=Path)
    args=parser.parse_args()
    require(args.runtime.is_absolute() and args.core.is_absolute(),'explicit absolute source roots required')
    if args.action=='plan':
        source=release.snapshot(args.runtime,args.core,args.expected_runtime)
        selected=load_plan(args.runtime,args.core)
        value={'schema':'hepta.runtime.release-formal-plan.v1',
               'source':pin(canonical(source)),'workflow':pin(selected['workflow_raw']),
               'selection':pin(selected['contract_raw']),
               'profiles':{name:{'run_steps':len(plan['steps']),'timeout_minutes':plan['timeout_minutes'],
                                'output_roots':plan['output_roots']} for name,plan in selected['profiles'].items()},
               'executed':False,'receipt_authorizes_execution':False,'full_language_formally_proved':False}
    elif args.action=='run':
        require(args.profile is not None and args.output is not None,'profile and fresh output required')
        report=run_profile(args.runtime,args.core,args.expected_runtime,args.profile,args.output)
        value={'profile':args.profile,'status':report['status'],'original_run_steps':len(report['steps']),
               'receipt':pin(regular(args.output/'receipt.json',32<<20))}
    else:
        require(args.evidence is not None and args.source_before is not None and args.output is not None,
                'complete transferred evidence, original source and fresh admission output required')
        source=release.decode(regular(args.source_before,16<<20))
        report=admit_all(args.runtime,args.core,args.expected_runtime,args.evidence,source)
        write_new(args.output,canonical(report))
        value={'profiles':list(report['profiles']),'admission':pin(canonical(report)),
               'receipt_authorizes_execution':False,'full_language_formally_proved':False}
    print(json.dumps(value,sort_keys=True,allow_nan=False))


if __name__=='__main__':
    main()

