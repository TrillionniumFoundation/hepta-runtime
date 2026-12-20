"""Persistent single launch and bounded worker. A negative result is retained, never retried."""
from pathlib import Path
import json, os, resource, shutil, signal, subprocess, sys, time, zipfile
from saved_contract import (need, read_pin, read_json, load_protocol, verify_profile,
    output_extent, write_json, write_bytes, sha)

def rss(pid):
    try:raw=Path('/proc/'+str(pid)+'/status').read_bytes()
    except FileNotFoundError:return 0
    need(len(raw)<=65536,'bounded child process status')
    for line in raw.splitlines():
        if line.startswith(b'VmRSS:'):return int(line.split()[1])*1024
    return 0

def main():
    wall,cpu=time.monotonic(),time.process_time()
    need(len(sys.argv)==3,'frozen protocol and exact SHA')
    p=load_protocol(sys.argv[1],sys.argv[2]);r=p['resources']
    claim,output=Path(p['persistent_claim_root']),Path(p['output_root'])
    need(claim.is_dir() and output.parent.is_dir(),'prepared claim and independent output parent')
    markers=[claim/'OWNER_LAUNCH_INTENT.json',claim/'OWNER_RESULT.json',claim/'CHILD_STDOUT_STDERR.txt',
             claim/'WORKER_RESULT_MIRROR.json',output]
    need(all(not v.exists() for v in markers),'no prior/unknown launch or output: never replay same event')
    need(shutil.disk_usage(output.parent).free>=r['minimum_free_bytes'],'frozen free-space admission')
    saved=json.loads((claim/'PRELAUNCH_SAVED.json').read_bytes())
    need(saved['protocol_sha256']==sys.argv[2] and saved['library_file_id']
         and type(saved['library_version']) is int and saved['library_version']>=0,'actual final Library checkpoint')
    archive=saved['archive'];read_pin(archive,cap=128*1024**2)
    need(os.getxattr(archive['path'],'user.library-file-id').decode()==saved['library_file_id']
         and int(os.getxattr(archive['path'],'user.library-file-version'))==saved['library_version'],'Library version attributes')
    with zipfile.ZipFile(archive['path']) as z:
        need(sha(z.read('event/preparation/PROTOCOL_FROZEN.json'))==sys.argv[2],
             'preserved archive actually contains final protocol')
    source=read_json(p['source_manifest_pin'])['files']
    need(str(Path(__file__).resolve())==source['owner_once.py']['path'],'actual owner origin')
    profile_before=verify_profile(p['runtime_profile_pin'])
    os.umask(0o077)
    write_json(markers[0],{'event_key':p['event_key'],'protocol_sha256':sys.argv[2],
        'unix_ns':time.time_ns(),'owner_pid':os.getpid(),'child_launch_count':1,
        'automatic_retry':False,'prelaunch_archive_sha256':archive['sha256']})
    environment=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',PYTHONHASHSEED='0')
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    termination,error,peak=None,None,0;code=None;result_pin=None;scientific_proven=False
    child=None
    try:
        with markers[2].open('xb') as stream:
            child=subprocess.Popen([p['python_entry'],'-B',source['evaluate_once.py']['path'],
                sys.argv[1],sys.argv[2],str(os.getpid())],cwd=claim,env=environment,
                stdout=stream,stderr=subprocess.STDOUT,start_new_session=True)
            while child.poll() is None:
                peak=max(peak,rss(child.pid))
                if time.monotonic()-wall>r['wall_seconds']:termination='wall_limit'
                elif peak>r['periodic_RSS_bytes']:termination='RSS_limit'
                elif markers[2].stat().st_size>r['log_bytes']:termination='log_limit'
                else:
                    try:output_extent(output,r['output_bytes'])
                    except BaseException as exc:termination='output_limit_or_identity:'+type(exc).__name__
                if termination:
                    try:os.killpg(child.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    break
                time.sleep(.05)
            code=child.wait(timeout=5)
        complete=output/'COMPLETE.json'
        operational=code==0 and termination is None and time.monotonic()-wall<=r['wall_seconds'] and complete.is_file()
        if operational:
            terminal=json.loads(complete.read_bytes());need(terminal['status']=='COMPLETE','worker terminal')
            result_pin=terminal['result'];result=read_json(result_pin)
            need(result['status']=='COMPLETE' and result['event_key']==p['event_key']
                 and result['protocol_sha256']==sys.argv[2] and result['terminal_identity_closure_passed'] is True,
                 'worker result identity and terminal binding')
            scientific_proven=result['continuous_all_state_nondecrease_proven_for_both_contrasts']
            need(type(scientific_proven) is bool and terminal['continuous_all_state_nondecrease_proven_for_both_contrasts']==scientific_proven
                 and result['quality_admission'] is False,'diagnostic scope only')
            output_extent(output,r['output_bytes'])
    except BaseException as exc:
        error={'type':type(exc).__name__,'message':str(exc)};operational=False
        if child is not None and child.poll() is None:
            try:os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            code=child.wait(timeout=5)
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    profile_after=None
    try:
        profile_after=verify_profile(p['runtime_profile_pin'])
        for pin in source.values():read_pin(pin)
        need(sha(Path(sys.argv[1]).read_bytes())==sys.argv[2],'owner protocol terminal closure')
    except BaseException as exc:
        error={'type':type(exc).__name__,'message':str(exc)};operational=False
    elapsed=time.monotonic()-wall
    operational=operational and elapsed<=r['wall_seconds']
    row={'event_key':p['event_key'],'protocol_sha256':sys.argv[2],
        'status':'COMPLETE' if operational else 'FAILED_OR_INCOMPLETE_NO_RETRY',
        'exit_code':code,'termination':termination,'identity_or_control_error':error,
        'child_launch_count':1,'automatic_retry':False,'result':result_pin,
        'quality_admission':False,'continuous_all_state_nondecrease_proven_for_both_contrasts':scientific_proven if operational else False,
        'complete_child_user_system_CPU_seconds':after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
        'owner_CPU_seconds_before_receipt':time.process_time()-cpu,
        'owner_entry_to_reaped_exit_and_checks_wall_seconds_before_receipt':elapsed,
        'periodic_peak_RSS_bytes':peak,'profile_before':profile_before,'profile_after':profile_after,
        'cost_scope':'Complete reaped worker CPU; owner samples include preflight/closure but exclude final receipt and printing.',
        'negative_or_unresolved_science_is_not_an_operational_failure':True}
    write_json(markers[1],row)
    if result_pin:write_bytes(markers[3],read_pin(result_pin))
    print(json.dumps(row,sort_keys=True),flush=True)
    return 0 if operational else 1

if __name__=='__main__':raise SystemExit(main())
