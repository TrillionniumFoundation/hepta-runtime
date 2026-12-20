"""One cached offline main build and two audit regressions; no MCP or native kernels."""
from pathlib import Path
import argparse,fcntl,json,os,re,resource,shutil,signal,stat,subprocess,sys,time,traceback
sys.path.insert(0,str(Path(__file__).parent))
from build_once import read,pin,write,sha,encode,need,verify_sources,cgroup_observed,group_cost

START=time.monotonic()
def retained_parent(p):
    raw,_=pin(Path(p['parent_build_result']['path']),p['parent_build_result'],16384)
    result=json.loads(raw)
    need(result['passed'] and result['source_manifest_sha256']==p['parent_source_manifest']['sha256'] and
         result['all_source_files_verified']==684 and len(result['passed_tests'])==5 and
         result['binary']['path']==p['parent_installed']['path'] and
         result['binary']['sha256']==p['parent_installed']['sha256'] and
         result['binary']['bytes']==p['parent_installed']['bytes'],'original successful build identity')
    binary,_=pin(Path(p['parent_installed']['path']),p['parent_installed'],256<<20)
    failed,_=pin(Path(p['failed_stdio_result']['path']),p['failed_stdio_result'],16384)
    failure=json.loads(failed)
    need(failure['passed'] is False and failure['tool_calls_started']==3 and
         failure['counts']['HIA_F32_patch_native_receipts']==2 and
         failure['counts']['KKT_native_receipts_verified']==0,'preserve original blocked MCP')
    return {'build_result_sha256':sha(raw),'installed_bytes':len(binary),'installed_sha256':sha(binary),
            'failed_stdio_result_sha256':sha(failed),'old_mcp_failed':True}

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--protocol',required=True);ap.add_argument('--sha256',required=True)
    args=ap.parse_args();raw,_=read(Path(args.protocol),65536)
    need(sha(raw)==args.sha256,'frozen audit-fix build protocol');p=json.loads(raw)
    need(p['schema']=='hepta.q147-kkt-consumer.audit-fix-build.v1','audit-fix build schema')
    out=Path(p['output_root']);out.mkdir(mode=0o700,exist_ok=False)
    write(out/'CLAIM.json',{'protocol_sha256':args.sha256,'pid':os.getpid(),'automatic_retry':False,
          'cargo_invocations_started':0,'new_MCP_or_native_or_model':0})
    result={'passed':False,'cargo_invocations_started':0,'new_MCP':0,'new_KKT':0,'new_F32_patch':0,
            'new_Actor':0,'new_DP':0,'new_host_oracle':0,'new_witness_encoding':0,
            'old_five_identity_tests_repeated':0,'old_59_native_qualification_repeated':0,
            'quality_admission':False,'production_admission':False,'historical_D_planning_gate':False}
    group=None;child=None;lock=None;error=None;code=1;steps=[];tests=[];installed=None
    try:
        pin(Path(__file__),p['driver'],65536)
        pin(Path(__file__).with_name('build_once.py'),p['helper'],65536)
        prep_raw,_=pin(Path(p['source_preparation_result']['path']),p['source_preparation_result'],16384)
        prep=json.loads(prep_raw)
        need(prep['passed'] and prep['formatter_invocations']==1 and prep['source_files_verified']==684 and
             prep['new_compile']==prep['new_tests']==prep['new_MCP']==prep['new_native']==0 and
             prep['source_manifest_sha256']==p['source_manifest']['sha256'] and
             prep['protocol_sha256']==p['source_preparation_protocol_sha256'],'actual qualified audit repair source')
        resource.setrlimit(resource.RLIMIT_CPU,(1200,1200))
        resource.setrlimit(resource.RLIMIT_AS,(10<<30,10<<30));resource.setrlimit(resource.RLIMIT_FSIZE,(1<<30,1<<30))
        need({0,1}<=os.sched_getaffinity(0),'two available CPUs');os.sched_setaffinity(0,{0,1});os.umask(0o022)
        group=cgroup_observed(p,out);write(out/'CGROUP_BEFORE.json',group_cost(group))
        source=Path(p['source_root']);cache=Path(p['cache_root'])
        need(shutil.disk_usage(cache).free>=4<<30,'at least4GiB free cache disk')
        mem={line.split(':')[0]:int(line.split()[1]) for line in Path('/proc/meminfo').read_text().splitlines()}
        need(mem['MemAvailable']>=14<<20,'at least14GiB available memory')
        lock=os.open(p['cache_lock'],os.O_RDWR|os.O_NOFOLLOW)
        need(stat.S_ISREG(os.fstat(lock).st_mode) and os.fstat(lock).st_nlink==1,'single-link cache lock')
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        manifest_raw,_=pin(Path(p['source_manifest']['path']),p['source_manifest'],262144)
        manifest=json.loads(manifest_raw);need(verify_sources(source,manifest)==18023341,'repaired684 byte closure')
        old_raw,_=pin(Path(p['parent_source_manifest']['path']),p['parent_source_manifest'],262144)
        old_manifest=json.loads(old_raw)
        need(verify_sources(Path(p['parent_source_root']),old_manifest)==18022172,'original684 retained source closure')
        need(manifest['parent_manifest_sha256']==sha(old_raw),'exact parent closure binding')
        parent_before=retained_parent(p);write(out/'PARENT_RECORDS_BEFORE.json',parent_before)
        for tool in p['toolchain_files']:pin(Path(tool['path']),tool,128<<20)
        env={k:v for k,v in os.environ.items() if not k.startswith(('CARGO','RUST','HEPTA_HIA_','HEPTA_TEST_'))}
        env.update(p['environment']);env.update({'CARGO_NET_OFFLINE':'true','CARGO_TERM_COLOR':'never','NO_COLOR':'1'})
        need(len(p['steps'])==2 and len(p['expected_tests'])==len(set(p['expected_tests']))==2,'one main and two exact new regressions')
        for ordinal,step in enumerate(p['steps']):
            need(ordinal<2 and time.monotonic()-START<1250,'bounded two cargo invocations')
            started=time.monotonic()
            entry={'ordinal':ordinal+1,'name':step['name'],'argv':step['argv'],'launch_intent_recorded':True,
                   'process_started':False,'exit_code':None,'timed_out':False}
            steps.append(entry);write(out/(step['name']+'.started.json'),entry)
            with (out/(step['name']+'.stdout')).open('xb') as so,(out/(step['name']+'.stderr')).open('xb') as se:
                child=subprocess.Popen(step['argv'],cwd=source,env=env,stdin=subprocess.DEVNULL,
                                       stdout=so,stderr=se,start_new_session=True)
                entry['process_started']=True;result['cargo_invocations_started']+=1
                try:entry['exit_code']=child.wait(timeout=min(step['wall_seconds'],max(.001,1250-(time.monotonic()-START))))
                except subprocess.TimeoutExpired:
                    entry['timed_out']=True;os.killpg(child.pid,signal.SIGKILL);entry['exit_code']=child.wait(timeout=5)
            entry['wall_seconds']=time.monotonic()-started;write(out/(step['name']+'.result.json'),entry)
            need(entry['exit_code']==0 and not entry['timed_out'],'completed cargo step '+step['name'])
            if ordinal==0:
                binary,metadata=read(cache/'target/debug/hepta-runtime',256<<20,cargo_output=True)
                destination=out/'installed-mcp';write(destination,binary);destination.chmod(0o500)
                installed={'path':str(destination),'bytes':len(binary),'sha256':sha(binary),
                           'cargo_output_links':metadata.st_nlink,'installed_links':destination.stat().st_nlink}
                pin(destination,installed);need(installed['installed_links']==1,'isolated single-link executable')
            else:
                stderr,_=read(out/(step['name']+'.stderr'),8<<20)
                for line in stderr.decode().splitlines():
                    if re.search(r'\bPASS\s+\[',line):tests.append(line.split()[-1])
                need(len(tests)==len(set(tests))==2 and set(tests)==set(p['expected_tests']),'exact two new audit regressions passed')
        need(verify_sources(source,manifest)==18023341,'new source retained after build')
        need(verify_sources(Path(p['parent_source_root']),old_manifest)==18022172,'original source retained after build')
        parent_after=retained_parent(p);write(out/'PARENT_RECORDS_AFTER.json',parent_after)
        need(parent_before==parent_after,'original binary and successful/failed records unchanged')
        pin(Path(installed['path']),installed)
        for tool in p['toolchain_files']:pin(Path(tool['path']),tool,128<<20)
        result.update(passed=True,all_source_files_verified=684,source_bytes=18023341,
            source_manifest_sha256=sha(manifest_raw),parent_source_manifest_sha256=sha(old_raw),
            binary=installed,passed_tests=tests,main_build_invocations=1,filtered_test_build_invocations=1,
            parent_installed_binary_unchanged=True,parent_successful_build_and_failed_stdio_preserved=True)
        code=0
    except BaseException as exc:
        error={'repr':repr(exc),'traceback':traceback.format_exc()}
        if child is not None and child.poll() is None:
            os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=5)
    finally:
        if group is not None:write(out/'CGROUP_AFTER.json',group_cost(group))
        if lock is not None:os.close(lock)
    result.update(error=error,steps=steps,protocol_sha256=args.sha256,wall_seconds=time.monotonic()-START,
        parent_CPU_seconds=time.process_time(),per_process_CPU_hard_seconds=1200,
        CPU1200_is_per_process_not_aggregate=True,automatic_retry=False,
        cgroup_CPU_accounting_file='CGROUP_AFTER.json',
        partial_counts_are_completed_or_explicitly_started_lower_bounds=True)
    write(out/'BUILD_RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True);return code
if __name__=='__main__':raise SystemExit(main())

