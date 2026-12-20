"""One frozen host-Rust Joint196 test batch; no server build or model call."""
from pathlib import Path
import hashlib,json,os,re,resource,signal,subprocess,sys,time,traceback

def need(value,message):
    if not value: raise ValueError(message)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def put(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    with path.open('xb') as file: file.write(raw);file.flush();os.fsync(file.fileno())
def pin_check(row):
    raw=Path(row['path']).read_bytes()
    need(len(raw)==row['bytes'] and sha(raw)==row['sha256'],'PIN:'+row['path'])
def source_check(protocol):
    for row in protocol['source_files']:
        raw=(Path(protocol['source_root'])/row['path']).read_bytes()
        need(len(raw)==row['bytes'] and sha(raw)==row['sha256'],'SOURCE:'+row['path'])
def main():
    protocol_path,expected=sys.argv[1:]
    raw=Path(protocol_path).read_bytes();need(sha(raw)==expected,'PROTOCOL_SHA256');p=json.loads(raw)
    need(p['schema']=='hepta.joint196.host-rust-test-only.v1','PROTOCOL_SCHEMA')
    need(len(p['commands'])==1 and p['commands'][0]['label']=='joint196_tests','ONE_TEST_COMMAND')
    step=p['commands'][0]
    need(step['wall_seconds']==360 and p['driver_wall_seconds']==400,'FIXED_WALL_BUDGET')
    need('test' in step['argv'] and 'build' not in step['argv'] and '--lib' in step['argv'] and step['argv'][-3:]==['joint196_','--','--test-threads=1'],'TEST_ONLY_ARGV')
    need(len(p['expected_test_names'])==11 and len(set(p['expected_test_names']))==11,'ELEVEN_DISTINCT_TESTS')
    out=Path(p['output_root']);out.mkdir(mode=0o700,exist_ok=False)
    put(out/'RUN_STARTED.json',{'protocol_sha256':expected,'pid':os.getpid(),'unix_time':time.time(),'one_test_only':True,'server_build_commands':0,'server_installations':0})
    start=time.monotonic();own_start=time.process_time();before=resource.getrusage(resource.RUSAGE_CHILDREN)
    row={'label':'joint196_tests','argv':step['argv'],'attempted':False,'started':False,'completed':False}
    result={'schema':'hepta.joint196.host-rust-test-only-result.v1','passed':False,'protocol_sha256':expected,'step':row,'server_build_commands':0,'server_installations':0,'native_HIA_calls':0,'model_forwards':0,'Actor_calls':0,'DP_calls':0,'optimizer_calls':0,'owner_mutations':0,'full_CI_claimed':False,'quality_admission':False,'native_solver_qualified':False}
    try:
        os.sched_setaffinity(0,set(p['CPU_affinity']));need(os.sched_getaffinity(0)==set(p['CPU_affinity']),'AFFINITY')
        for pin in p['pins']:pin_check(pin)
        source_check(p)
        env=dict(p['environment'])
        row['attempted']=True;put(out/'joint196_tests.attempted.json',row)
        child_before=resource.getrusage(resource.RUSAGE_CHILDREN);began=time.monotonic();proc=None;cleanup=[]
        with (out/'joint196_tests.stdout').open('xb') as stdout,(out/'joint196_tests.stderr').open('xb') as stderr:
            try:
                proc=subprocess.Popen(step['argv'],cwd=p['source_root'],env=env,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,start_new_session=True,close_fds=True)
                row.update(started=True,pid=proc.pid);put(out/'joint196_tests.started.json',row)
                proc.wait(timeout=min(step['wall_seconds'],max(1,p['driver_wall_seconds']-(time.monotonic()-start))))
            except BaseException as error:
                row.update(error=type(error).__name__+':'+str(error),timed_out=isinstance(error,subprocess.TimeoutExpired))
                if proc is not None and proc.poll() is None:
                    try:os.killpg(proc.pid,signal.SIGKILL);cleanup.append('SIGKILL')
                    except ProcessLookupError:pass
                    try:proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:row['unreaped_after_cleanup']=True
            finally:
                if proc is not None:row.update(completed=proc.poll() is not None,exit_code=proc.returncode)
        child_after=resource.getrusage(resource.RUSAGE_CHILDREN)
        row.update(cleanup_signals=cleanup,wall_seconds=time.monotonic()-began,reaped_children_CPU_seconds=child_after.ru_utime+child_after.ru_stime-child_before.ru_utime-child_before.ru_stime)
        for stream in ['stdout','stderr']:
            raw=(out/('joint196_tests.'+stream)).read_bytes();row[stream]={'bytes':len(raw),'sha256':sha(raw)}
        put(out/'joint196_tests.receipt.json',row)
        need(row.get('exit_code')==0 and row['completed'] and not row.get('error'),'TEST_PROCESS_TERMINAL')
        need(time.monotonic()-start<p['driver_wall_seconds'],'DRIVER_WALL')
        stdout=(out/'joint196_tests.stdout').read_text()
        names=re.findall(r'^test (\S+) \.\.\. ok$',stdout,re.M)
        need(sorted(names)==sorted(p['expected_test_names']),'EXACT_TEST_NAMES')
        need('11 passed; 0 failed; 0 ignored;' in stdout,'EXACT_TEST_SUMMARY')
        source_check(p)
        for pin in p['pins']:pin_check(pin)
        result.update(passed=True,tests_passed=11,tests_failed=0,test_names=names,all_source_and_runtime_pins_unchanged=True,original_servers_unchanged=True)
    except BaseException as error:
        result.update(error=type(error).__name__+':'+str(error),traceback=traceback.format_exc())
    finally:
        child=resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(wall_seconds=time.monotonic()-start,driver_CPU_seconds=time.process_time()-own_start,reaped_children_CPU_seconds=child.ru_utime+child.ru_stime-before.ru_utime-before.ru_stime,maximum_child_RSS_KiB=child.ru_maxrss,completed_unix=time.time(),build_cache_reused=p['build_cache_reused'],nested_child_CPU_already_in_reaped_total=True)
        put(out/'TEST_RESULT.json',result)
        print(json.dumps({'passed':result['passed'],'test_command_started':row['started'],'test_command_reaped':row['completed'],'wall_seconds':result['wall_seconds'],'native_HIA_calls':0}),flush=True)
    return 0 if result['passed'] else 2
if __name__=='__main__':sys.exit(main())
