"""One bounded fixed aligned128 development factorial; no fitting or test reads."""
from pathlib import Path
import hashlib
import json
import os
import resource
import stat
import sys
import time
import traceback

EVENT = 'wsp4e1f-hcsn-aligned128-factorial-20261221-v2'

def need(ok, reason):
    if not ok: raise ValueError(reason)

def identity(path):
    p=Path(path);a=p.lstat()
    need(stat.S_ISREG(a.st_mode), 'regular frozen file: '+str(p))
    raw=p.read_bytes();b=p.lstat()
    fields=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    need(fields(a)==fields(b) and len(raw)==a.st_size, 'stable frozen file: '+str(p))
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

def put(path, value):
    raw=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())

def lower(resource_id, soft, hard):
    old=resource.getrlimit(resource_id)
    need(all(v==resource.RLIM_INFINITY or v>=n for v,n in zip(old,(soft,hard))), 'inherited limit insufficient; never raised')
    resource.setrlimit(resource_id,(soft,hard))

def main():
    started=time.monotonic();self_cpu=time.process_time();before=resource.getrusage(resource.RUSAGE_CHILDREN)
    need(len(sys.argv)==3, 'protocol path and SHA')
    protocol_path=Path(sys.argv[1]);raw=protocol_path.read_bytes()
    need(hashlib.sha256(raw).hexdigest()==sys.argv[2], 'protocol SHA')
    p=json.loads(raw);need(p.get('scientific_execution_authorized') is True, 'not released')
    need(p['event_key']==EVENT and p['execution_host']=='desktop', 'fixed event/host')
    root=Path(p['event_root']);need(root.resolve(strict=True)==root, 'canonical event root')
    release_pin=p['root_release'];need(identity(release_pin['path'])=={k:release_pin[k] for k in ('bytes','sha256')}, 'release pin')
    release=json.loads(Path(release_pin['path']).read_bytes())
    need(release.get('authorized') is True and release.get('event_key')==EVENT and release.get('prepared_protocol_sha256')==p['prepared_protocol_sha256'], 'independent event release')
    execution=root/'execution';execution.mkdir()
    result={'schema':'hcsn.aligned128.owner.v1','event_key':EVENT,'status':'RUNNING',
            'protocol_sha256':sys.argv[2],'builds_attempted':0,'scientific_processes_attempted':0,
            'commands':[],'training_steps':0,'label_fit_steps':0,'official_test_reads':0,
            'automatic_retry':False,'production_authority':False}
    outcome=1;support=None;group=None;cpu_start=None
    try:
        need(identity(root/'source/bounded_support.py')==p['support_identity'],'support identity')
        sys.path.insert(0,str(root/'source'));import bounded_support as support
        groups=[line[3:] for line in Path('/proc/self/cgroup').read_text().splitlines() if line.startswith('0::')]
        need(len(groups)==1 and p['unit_name'] in groups[0],'unique bounded cgroup')
        group=Path('/sys/fs/cgroup')/groups[0].lstrip('/')
        memory=(group/'memory.max').read_text().strip();quota,period=(group/'cpu.max').read_text().split()
        need(memory!='max' and int(memory)<=1073741824,'one GiB cgroup')
        need(quota!='max' and int(quota)<=int(period),'one core cgroup')
        cpu_start=support.cgroup_cpu_usecs()
        lower(resource.RLIMIT_CORE,0,0);lower(resource.RLIMIT_FSIZE,16777216,16777216);lower(resource.RLIMIT_CPU,90,91)
        affinity=sorted(os.sched_getaffinity(0));need(bool(affinity),'nonempty inherited affinity')
        memory_lines=dict(line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines())
        available=int(memory_lines['MemAvailable'].split()[0])*1024
        need(available>=1073741824,'host memory reserve')
        need(support.disk_observation(root)['free_bytes']>=p['limits']['minimum_free_bytes_before'],'free disk reserve')
        result['resource_identity']={'cgroup':groups[0],'memory_max':memory,'cpu_max':[quota,period],
                                     'affinity_inherited':affinity,'host_available_memory_bytes':available,
                                     'compiler_version_probe_calls':0}
        for pin in p['pins']:need(identity(pin['path'])=={k:pin[k] for k in ('bytes','sha256')},'source/input/runtime pin: '+pin['path'])
        for group,forward_count in [('group16',23920),('aligned11',16445)]:
            prior_path=root/'inherited'/group/'run/RESULT.json'
            prior=json.loads(prior_path.read_bytes())
            prior_owner=json.loads((root/'inherited'/group/'execution/OWNER_RESULT.json').read_bytes())
            need(prior_owner.get('status')=='COMPLETE' and prior.get('qualified') is True
                 and prior.get('forward_calls')==forward_count and prior.get('samples')==1495
                 and prior_owner.get('scientific_result')==identity(prior_path), 'cached original body provenance: '+group)
        teacher=json.loads((root/'inherited/aligned11/run/TEACHER_QUALIFICATION.json').read_bytes())
        need(teacher.get('passed') is True and teacher.get('feature_word_mismatches')==0
             and teacher.get('feature_map')==[0,1,3,2,4,5,7,6], 'prior actual aligned teacher feature qualification')
        put(execution/'STARTED.json',result)
        (root/'build').mkdir()
        need([x['label'] for x in p['commands']]==['compile','aligned128_factorial'],'two fixed commands')
        for step in p['commands']:
            command_out=execution/step['label'];command_out.mkdir()
            row={'label':step['label'],'argv':step['argv'],'attempted':False};result['commands'].append(row)
            if step['label']=='compile':result['builds_attempted']+=1
            else:
                result['compiled_binary']=identity(Path(p['binary_path']))
                result['scientific_processes_attempted']+=1
            support.run_command(p,step,command_out,row,started,cpu_start)
            need(row.get('exit_code')==0 and row.get('error') is None and row.get('complete_pipe_eof') is True
                 and row.get('all_logs_retained') is True and row.get('wall_seconds',float('inf'))<=step['wall_seconds'], 'command failed: '+step['label'])
        scientific=json.loads((root/'run/RESULT.json').read_bytes())
        terminal=json.loads((root/'run/WORKER_TERMINAL.json').read_bytes())
        expected=p['expected_result_fields']
        need(all(scientific.get(k)==v for k,v in expected.items()),'complete fixed scientific counters/gates')
        need(all(terminal.get(k)==v for k,v in p['expected_terminal_fields'].items()),'complete actual worker terminal')
        for item in p['fixed_output_sizes']:
            need((root/item['path']).stat().st_size==item['bytes'],'fixed output extent: '+item['path'])
        result['actual_candidate_files']=[]
        for mask in range(128):
            name='mask_%03d.hcsnq'%mask
            actual=identity(root/'run/models'/name)
            need(actual==identity(root/'inputs/models'/name),'actual full candidate roundtrip: '+name)
            result['actual_candidate_files'].append({'path':'run/models/'+name,**actual})
        result['scientific_result']=identity(root/'run/RESULT.json')
        result['worker_terminal']=identity(root/'run/WORKER_TERMINAL.json')
        result['status']='COMPLETE';outcome=0
    except BaseException as error:
        result['status']='FAILED';result['error']=repr(error);result['traceback']=traceback.format_exc()
    finally:
        checks=[]
        for pin in p['pins']:
            check={'path':pin['path'],'expected':{k:pin[k] for k in ('bytes','sha256')}}
            try:check['actual']=identity(pin['path']);check['passed']=check['actual']==check['expected']
            except BaseException as error:check.update(passed=False,error=repr(error))
            checks.append(check)
        result['final_identity_checks']=checks
        if not all(x['passed'] for x in checks):result['status']='FAILED';outcome=1
        terminal_path=root/'run/WORKER_TERMINAL.json'
        if terminal_path.is_file():result['worker_terminal_present_on_exit']=identity(terminal_path)
        payload=[]
        for path in sorted(root.rglob('*')):
            if path.is_file() and path.name not in ('OWNER_RESULT.json','PAYLOAD_MANIFEST.json'):
                payload.append({'path':path.relative_to(root).as_posix(),**identity(path)})
        put(execution/'PAYLOAD_MANIFEST.json',{'files':payload,'owner_and_manifest_self_excluded':True})
        disk=support.disk_observation(root) if support is not None else None
        children=resource.getrusage(resource.RUSAGE_CHILDREN)
        result['reaped_children_CPU_seconds']=children.ru_utime+children.ru_stime-before.ru_utime-before.ru_stime
        result['whole_cgroup_CPU_seconds_through_manifest']=(support.cgroup_cpu_usecs()-cpu_start)/1e6 if support is not None and cpu_start is not None else None
        result['owner_CPU_seconds']=time.process_time()-self_cpu
        result['combined_CPU_seconds']=result['owner_CPU_seconds']+result['reaped_children_CPU_seconds']
        result['wall_seconds']=time.monotonic()-started
        result['max_children_RSS_bytes_linux']=children.ru_maxrss*1024
        result['timing_scope']='owner entry through final identity/output manifest, excluding final owner JSON and outer launcher; cgroup interval begins after cgroup admission'
        result['final_disk_observation']=disk
        result['final_resource_acceptance']={
            'wall':result['wall_seconds']<=180,'additive_CPU':result['combined_CPU_seconds']<=90,
            'cgroup_CPU':result['whole_cgroup_CPU_seconds_through_manifest'] is not None and result['whole_cgroup_CPU_seconds_through_manifest']<=90,
            'owned_tree':disk is not None and disk['owned_regular_and_symlink_logical_bytes']+65536<=67108864,
            'free_reserve':disk is not None and disk['free_bytes']>=536870912}
        if not all(result['final_resource_acceptance'].values()):result['status']='FAILED';outcome=1
        result['missing_terminal_policy']='If OS termination prevents worker terminal publication, counts are unknown with journal prefix retained; never infer zero or retry.'
        put(execution/'OWNER_RESULT.json',result)
        print(json.dumps({'status':result['status'],'CPU':result['combined_CPU_seconds'],'wall':result['wall_seconds'],
                          'builds_attempted':result['builds_attempted'],'scientific_processes_attempted':result['scientific_processes_attempted']},allow_nan=False))
    return outcome

if __name__=='__main__':raise SystemExit(main())
