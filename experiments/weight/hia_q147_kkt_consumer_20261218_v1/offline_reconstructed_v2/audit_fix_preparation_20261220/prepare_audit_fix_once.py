"""Prepare one isolated audit-validator repair; one formatter, no build or MCP."""
from pathlib import Path
import argparse,json,os,resource,signal,subprocess,sys,time,traceback
sys.path.insert(0,str(Path(__file__).parent))
from build_once import read,pin,write,sha,encode,need,verify_sources,duration_us,group_cost

START=time.monotonic()
def envelope(p,out):
    unit=p['systemd']['unit']
    names=['Id','Type','ExitType','RemainAfterExit','RuntimeMaxUSec','MemoryMax',
           'CPUQuotaPerSecUSec','Nice','KillMode','TimeoutStopUSec','SendSIGKILL',
           'KillSignal','FinalKillSignal','MainPID','ControlGroup','TasksMax']
    argv=['/usr/bin/systemctl','--user','show',unit,'--no-pager','--property='+','.join(names)]
    proc=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                        text=True,timeout=5,env={**os.environ,'LC_ALL':'C','SYSTEMD_PAGER':''})
    props={}
    for line in proc.stdout.splitlines():
        k,sep,v=line.partition('=');need(sep and k not in props,'systemd property');props[k]=v
    current=Path('/proc/self/cgroup').read_text()
    write(out/'SYSTEMD_ENVELOPE_OBSERVED.json',{'argv':argv,'returncode':proc.returncode,
          'stdout':proc.stdout,'stderr':proc.stderr,'properties':props,'self_cgroup':current})
    need(proc.returncode==0 and set(props)==set(names),'complete systemd envelope')
    exact={'Id':unit,'Type':'exec','ExitType':'main','RemainAfterExit':'no','MemoryMax':str(512<<20),
           'Nice':'15','KillMode':'control-group','SendSIGKILL':'yes','KillSignal':'15',
           'FinalKillSignal':'9','MainPID':str(os.getpid()),'TasksMax':'32'}
    need(all(props[k]==v for k,v in exact.items()),'fixed source-preparation limits')
    need(duration_us(props['RuntimeMaxUSec'])==240_000_000 and
         duration_us(props['TimeoutStopUSec'])==5_000_000 and
         duration_us(props['CPUQuotaPerSecUSec'])==1_000_000,'fixed time and CPU envelope')
    groups=[x.split(':',2)[2] for x in current.splitlines() if x.startswith('0::')]
    need(groups==[props['ControlGroup']] and groups[0].endswith('/'+unit),'own service cgroup')
    group=Path('/sys/fs/cgroup')/groups[0].lstrip('/')
    need((group/'memory.max').read_text().strip()==str(512<<20),'actual memory.max')
    quota,period=map(int,(group/'cpu.max').read_text().split());need(quota==period,'actual one-CPU quota')
    return group

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--protocol',required=True);ap.add_argument('--sha256',required=True)
    args=ap.parse_args();raw,_=read(Path(args.protocol),65536)
    need(sha(raw)==args.sha256,'frozen preparation protocol');p=json.loads(raw)
    need(p['schema']=='hepta.q147-kkt-consumer.audit-fix-source-preparation.v1','preparation schema')
    out=Path(p['output_root']);out.mkdir(mode=0o700,exist_ok=False)
    write(out/'CLAIM.json',{'protocol_sha256':args.sha256,'pid':os.getpid(),'automatic_retry':False,
          'formatter_launch_attempts':0,'formatter_processes_started':0,'new_compile_tests_MCP_native':0})
    result={'passed':False,'automatic_retry':False,'source_files_copied':0,
            'formatter_launch_attempts':0,'formatter_processes_started':0,
            'new_compile':0,'new_tests':0,'new_MCP':0,'new_native':0,'new_Actor':0,'new_DP':0}
    group=None;child=None;error=None;code=1
    try:
        pin(Path(__file__),p['driver'],65536)
        pin(Path(__file__).with_name('build_once.py'),p['helper'],65536)
        resource.setrlimit(resource.RLIMIT_CPU,(20,20))
        resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
        resource.setrlimit(resource.RLIMIT_FSIZE,(64<<20,64<<20))
        need(1 in os.sched_getaffinity(0),'CPU1 available');os.sched_setaffinity(0,{1});os.umask(0o077)
        group=envelope(p,out);write(out/'CGROUP_BEFORE.json',group_cost(group))
        parent_raw,_=pin(Path(p['parent_manifest']['path']),p['parent_manifest'],262144)
        parent=json.loads(parent_raw);original=Path(p['parent_source_root'])
        need(verify_sources(original,parent)==18022172,'qualified original684 source bytes')
        build_raw,_=pin(Path(p['parent_build_result']['path']),p['parent_build_result'],16384)
        build=json.loads(build_raw)
        need(build['passed'] and build['all_source_files_verified']==684 and
             build['source_manifest_sha256']==sha(parent_raw) and len(build['passed_tests'])==5,
             'preserved original qualified build, not rerun')
        failed_raw,_=pin(Path(p['failed_stdio_result']['path']),p['failed_stdio_result'],16384)
        failed=json.loads(failed_raw)
        need(failed['passed'] is False and failed['tool_calls_started']==3 and
             failed['counts']['HIA_F32_patch_native_receipts']==2 and
             failed['counts']['KKT_native_receipts_verified']==0 and
             failed['close']['graceful_exit'] and failed['close']['process_returncode']==0,
             'exact preserved pre-dispatch failure')
        expected_raw,_=pin(Path(p['expected_manifest']['path']),p['expected_manifest'],262144)
        expected=json.loads(expected_raw)
        old={x['path']:x for x in parent['all_source_files']}
        new={x['path']:x for x in expected['all_source_files']}
        wanted=['src/mcp/runtime/request_audit.rs','src/mcp/runtime/request_audit_tests.rs']
        need(len(old)==len(new)==684 and set(old)==set(new),'same complete684 path set')
        need(sorted(k for k in old if old[k]!=new[k])==wanted,'only two audited source changes')
        need(expected['parent_manifest_sha256']==sha(parent_raw) and
             expected['repair_source_commit']==p['repair_source_commit'],'parent and reviewed repair identity')
        overlays=p['overlays'];need([x['relative_path'] for x in overlays]==wanted,'two exact overlay paths')
        overlay_raw={}
        for x in overlays:
            data,_=pin(Path(x['path']),x,131072)
            need((len(data),sha(data))==(new[x['relative_path']]['bytes'],new[x['relative_path']]['sha256']),
                 'overlay matches expected full source manifest')
            overlay_raw[x['relative_path']]=data
        source=Path(p['source_root']);source.mkdir(mode=0o700,exist_ok=False)
        for item in parent['all_source_files']:
            rel=item['path'];data,_=pin(original/rel,item,32<<20)
            if rel in overlay_raw:data=overlay_raw[rel]
            target=source/rel;target.parent.mkdir(mode=0o700,parents=True,exist_ok=True);write(target,data)
            result['source_files_copied']+=1
        need(verify_sources(source,expected)==18023341,'exact patched684 closure before formatting')
        fmt=p['formatter'];pin(Path(fmt['path']),fmt,16<<20)
        argv=[fmt['path'],'--edition','2021','--config-path',str(source/'rustfmt.toml')]+[str(source/x) for x in wanted]
        need(argv==p['formatter_argv'],'exact single formatter argv')
        write(out/'FORMAT_INTENT.json',{'argv':argv,'launch_attempt':1,'wall_seconds':60})
        result['formatter_launch_attempts']=1
        began=time.monotonic()
        with (out/'rustfmt.stdout').open('xb') as so,(out/'rustfmt.stderr').open('xb') as se:
            child=subprocess.Popen(argv,cwd=source,stdin=subprocess.DEVNULL,stdout=so,stderr=se,
                                   start_new_session=True,env={**os.environ,'LC_ALL':'C'})
            result['formatter_processes_started']=1
            result['formatter_exit_code']=child.wait(timeout=60)
        result['formatter_wall_seconds']=time.monotonic()-began
        need(result['formatter_exit_code']==0,'formatter exited successfully')
        need(verify_sources(source,expected)==18023341,'formatter preserved exact reviewed684 bytes')
        need(verify_sources(original,parent)==18022172,'original684 source retained unchanged')
        pin(Path(fmt['path']),fmt,16<<20)
        pin(Path(p['parent_build_result']['path']),p['parent_build_result'],16384)
        pin(Path(p['failed_stdio_result']['path']),p['failed_stdio_result'],16384)
        write(out/'SOURCE_MANIFEST_FROZEN.json',expected_raw)
        result.update(passed=True,source_files_verified=684,source_bytes=18023341,
            source_manifest_sha256=sha(expected_raw),parent_manifest_sha256=sha(parent_raw),
            parent_source_unchanged=True,formatter_invocations=1,reviewed_source_bytes_preserved=True)
        code=0
    except BaseException as exc:
        error={'repr':repr(exc),'traceback':traceback.format_exc()}
        if child is not None and child.poll() is None:
            os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=5)
    finally:
        if group is not None:write(out/'CGROUP_AFTER.json',group_cost(group))
    usage=resource.getrusage(resource.RUSAGE_CHILDREN)
    result.update(error=error,protocol_sha256=args.sha256,wall_seconds=time.monotonic()-START,
        parent_CPU_seconds=time.process_time(),children_CPU_seconds=usage.ru_utime+usage.ru_stime,
        per_process_CPU20_not_aggregate=True,partial_counts_are_explicit_started_lower_bounds=True)
    write(out/'PREPARATION_RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True);return code
if __name__=='__main__':raise SystemExit(main())

