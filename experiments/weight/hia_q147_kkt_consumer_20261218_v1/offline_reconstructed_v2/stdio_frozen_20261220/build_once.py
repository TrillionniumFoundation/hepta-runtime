"""One offline locked main build plus one filtered test build; never launches MCP."""
from pathlib import Path
import argparse,fcntl,hashlib,json,os,re,resource,shutil,signal,stat,subprocess,time,traceback

START=time.monotonic()
def need(ok,label):
    if not ok:raise ValueError(label)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def encode(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def write(path,value):
    raw=value if isinstance(value,bytes) else encode(value)
    with path.open('xb') as out:out.write(raw);out.flush();os.fsync(out.fileno())
def read(path,cap=512<<20,cargo_output=False,expected_links=1):
    need(path.is_absolute() and path.resolve()==path,'canonical source '+str(path))
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size<=cap and
             (before.st_nlink==expected_links or cargo_output),'bounded regular file '+str(path))
        chunks=[];total=0
        while True:
            part=os.read(fd,65536)
            if not part:break
            total+=len(part);need(total<=cap,'read extent');chunks.append(part)
        after=os.fstat(fd)
        fields=('st_dev','st_ino','st_size','st_nlink','st_mtime_ns','st_ctime_ns')
        need(all(getattr(before,k)==getattr(after,k) for k in fields),'stable read '+str(path))
        return b''.join(chunks),before
    finally:os.close(fd)
def pin(path,expected,cap=512<<20,cargo_output=False):
    raw,metadata=read(path,cap,cargo_output,expected.get('link_count',1))
    need((len(raw),sha(raw))==(expected['bytes'],expected['sha256']),'exact pin '+str(path))
    return raw,metadata
def prior_build_observation(protocol):
    prior=protocol['prior_build_record']
    raw,_=pin(Path(prior['path']),prior,16384)
    value=json.loads(raw)
    need(value['passed'] is True and value['all_source_files_verified']==678 and
         value['source_manifest_sha256']==protocol['prior_source_manifest_sha256'] and
         value['binary']['path']==protocol['old_installed']['path'] and
         value['binary']['bytes']==protocol['old_installed']['bytes'] and
         value['binary']['sha256']==protocol['old_installed']['sha256'],
         'exact historical build record, not current binary recovery')
    old=Path(protocol['old_installed']['path'])
    need(protocol['prior_binary_observation']=='missing_before_this_build' and
         old.is_absolute() and old.parent.resolve()==old.parent,
         'explicit frozen missing prior binary observation')
    try:old.lstat()
    except FileNotFoundError:pass
    else:raise ValueError('previously missing prior binary path appeared; re-review instead of modification')
    return {'historical_build_result_sha256':sha(raw),'prior_binary_path':str(old),
            'observed_absent':True,'prior_binary_recovered':False,
            'old_binary_unchanged_claimed':False}
def duration_us(text):
    pieces=re.findall(r'([0-9]+)(us|ms|min|s|h)',text)
    need(''.join(a+b for a,b in pieces)==text.replace(' ',''),'systemd duration')
    scale={'us':1,'ms':1000,'s':1000000,'min':60000000,'h':3600000000}
    return sum(int(a)*scale[b] for a,b in pieces)
def cgroup_observed(protocol,out):
    unit=protocol['systemd']['unit']
    names=['Id','Type','ExitType','RemainAfterExit','RuntimeMaxUSec','MemoryMax',
           'CPUQuotaPerSecUSec','Nice','KillMode','TimeoutStopUSec','SendSIGKILL',
           'KillSignal','FinalKillSignal','MainPID','ControlGroup','TasksMax']
    command=['/usr/bin/systemctl','--user','show',unit,'--no-pager','--property='+','.join(names)]
    p=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                     text=True,timeout=5,env={**os.environ,'LC_ALL':'C','SYSTEMD_PAGER':''})
    props={}
    for line in p.stdout.splitlines():
        k,sep,v=line.partition('=');need(sep and k not in props,'systemd field');props[k]=v
    record={'argv':command,'returncode':p.returncode,'stdout':p.stdout,'stderr':p.stderr,
            'properties':props,'self_cgroup':Path('/proc/self/cgroup').read_text()}
    write(out/'SYSTEMD_ENVELOPE_OBSERVED.json',record)
    need(p.returncode==0 and set(props)==set(names),'complete systemd properties')
    exact={'Id':unit,'Type':'exec','ExitType':'main','RemainAfterExit':'no',
           'MemoryMax':str(12<<30),'Nice':'15','KillMode':'control-group',
           'SendSIGKILL':'yes','KillSignal':'15','FinalKillSignal':'9',
           'MainPID':str(os.getpid()),'TasksMax':'128'}
    need(all(props[k]==v for k,v in exact.items()),'exact systemd limits')
    need(duration_us(props['RuntimeMaxUSec'])==1300_000_000 and
         duration_us(props['TimeoutStopUSec'])==5_000_000 and
         duration_us(props['CPUQuotaPerSecUSec'])==2_000_000,'systemd time/CPU limits')
    groups=[line.split(':',2)[2] for line in record['self_cgroup'].splitlines() if line.startswith('0::')]
    need(groups==[props['ControlGroup']] and props['ControlGroup'].endswith('/'+unit),'same cgroup')
    group=Path('/sys/fs/cgroup')/props['ControlGroup'].lstrip('/')
    need((group/'memory.max').read_text().strip()==str(12<<30),'actual cgroup memory.max')
    quota,period=map(int,(group/'cpu.max').read_text().split());need(quota==2*period,'actual CPU quota2')
    return group
def group_cost(group):
    result={}
    for name in ['cpu.stat','memory.current','memory.peak','memory.events','pids.current']:
        p=group/name
        if p.is_file():result[name]=p.read_text()
    return result
def verify_sources(root,manifest):
    need(len(manifest['all_source_files'])==684,'complete684 source manifest')
    for expected in manifest['all_source_files']:
        rel=Path(expected['path']);need(not rel.is_absolute() and '..' not in rel.parts,'contained source')
        pin(root/rel,expected,32<<20)
    return sum(x['bytes'] for x in manifest['all_source_files'])
def create_build_source(protocol,source,manifest):
    original=Path(protocol['formatted_source_root'])
    raw,_=pin(Path(protocol['formatted_source_manifest']['path']),protocol['formatted_source_manifest'],262144)
    previous=json.loads(raw);verify_sources(original,previous)
    need(previous==manifest,'build copy uses exact formatted684 closure')
    source.mkdir(mode=0o700,exist_ok=False)
    for expected in previous['all_source_files']:
        rel=Path(expected['path']);data,_=pin(original/rel,expected,32<<20)
        target=source/rel;target.parent.mkdir(mode=0o700,parents=True,exist_ok=True);write(target,data)
    verify_sources(source,manifest);return previous
def main():
    a=argparse.ArgumentParser();a.add_argument('--protocol',required=True);a.add_argument('--sha256',required=True);args=a.parse_args()
    raw,_=read(Path(args.protocol),131072);need(sha(raw)==args.sha256,'frozen protocol SHA');p=json.loads(raw)
    need(p['schema']=='hepta.q147-kkt-consumer.build-qualification.v2','build schema')
    out=Path(p['output_root']);out.mkdir(mode=0o700,exist_ok=False)
    write(out/'CLAIM.json',{'protocol_sha256':args.sha256,'automatic_retry':False,'pid':os.getpid(),'counts':{'cargo_invocations_started':0,'model_or_HIA_calls':0}})
    code=1;error=None;steps=[];child=None;group=None;lock=None;installed=None;tests=[]
    result={'passed':False,'new_HIA_calls':0,'new_Actor':0,'new_value_DP':0,'new_dot_oracle':0,
            'cargo_invocations_started':0,'full_release_gates':False,'aggregate_CPU1200_claimed':False}
    try:
        pin(Path(__file__),p['driver'],131072)
        prepraw,_=pin(Path(p['source_preparation_result']['path']),p['source_preparation_result'],16384)
        prep=json.loads(prepraw)
        need(prep['passed'] and prep['formatter_invocations']==1 and prep['new_compile']==prep['new_native']==prep['new_tests']==0 and
             prep['source_manifest_sha256']==p['source_manifest']['sha256'] and
             prep['protocol_sha256']==p['source_preparation_protocol_expected_sha256'],'qualified exact source preparation')
        need(resource.getrlimit(resource.RLIMIT_CPU)[1] in (resource.RLIM_INFINITY,) or
             resource.getrlimit(resource.RLIMIT_CPU)[1]>=1200,'inherited CPU budget')
        resource.setrlimit(resource.RLIMIT_CPU,(1200,1200));resource.setrlimit(resource.RLIMIT_AS,(10<<30,10<<30))
        resource.setrlimit(resource.RLIMIT_FSIZE,(1<<30,1<<30))
        need({0,1}<=os.sched_getaffinity(0),'two available CPUs');os.sched_setaffinity(0,{0,1});os.umask(0o022)
        group=cgroup_observed(p,out);write(out/'CGROUP_BEFORE.json',group_cost(group))
        source=Path(p['source_root']);cache=Path(p['cache_root'])
        need(shutil.disk_usage(cache).free>=4<<30,'at least4GiB free cache disk')
        mem={line.split(':')[0]:int(line.split()[1]) for line in Path('/proc/meminfo').read_text().splitlines()}
        need(mem['MemAvailable']>=14<<20,'at least14GiB available memory')
        lock=os.open(p['cache_lock'],os.O_RDWR|os.O_NOFOLLOW)
        need(stat.S_ISREG(os.fstat(lock).st_mode) and os.fstat(lock).st_nlink==1,'single-link cache lock')
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        mraw,_=pin(Path(p['source_manifest']['path']),p['source_manifest'],262144)
        manifest=json.loads(mraw);previous=create_build_source(p,source,manifest)
        total=verify_sources(source,manifest)
        need(total==p['source_bytes'],'exact frozen source bytes')
        prior_before=prior_build_observation(p);write(out/'PRIOR_BUILD_OBSERVATION_BEFORE.json',prior_before)
        for tool in p['toolchain_files']:pin(Path(tool['path']),tool,128<<20)
        env={k:v for k,v in os.environ.items() if not k.startswith(('CARGO','RUST','HEPTA_HIA_','HEPTA_TEST_'))}
        env.update(p['environment']);env.update({'CARGO_NET_OFFLINE':'true','CARGO_TERM_COLOR':'never','NO_COLOR':'1'})
        for ordinal,step in enumerate(p['steps']):
            need(ordinal<2 and time.monotonic()-START<1250,'bounded two cargo steps')
            started=time.monotonic();entry={'ordinal':ordinal+1,'name':step['name'],'argv':step['argv'],'started':True,'exit_code':None,'timed_out':False}
            steps.append(entry);write(out/(step['name']+'.started.json'),entry)
            with (out/(step['name']+'.stdout')).open('xb') as so,(out/(step['name']+'.stderr')).open('xb') as se:
                child=subprocess.Popen(step['argv'],cwd=source,env=env,stdin=subprocess.DEVNULL,stdout=so,stderr=se,start_new_session=True)
                result['cargo_invocations_started']+=1
                try:entry['exit_code']=child.wait(timeout=min(step['wall_seconds'],max(.001,1250-(time.monotonic()-START))))
                except subprocess.TimeoutExpired:
                    entry['timed_out']=True;os.killpg(child.pid,signal.SIGKILL);entry['exit_code']=child.wait(timeout=5)
            entry['wall_seconds']=time.monotonic()-started;write(out/(step['name']+'.result.json'),entry)
            need(entry['exit_code']==0 and not entry['timed_out'],'cargo step completed '+step['name'])
            if ordinal==0:
                b,meta=read(cache/'target/debug/hepta-runtime',256<<20,cargo_output=True)
                dest=out/'installed-mcp';write(dest,b);dest.chmod(0o500)
                installed={'path':str(dest),'bytes':len(b),'sha256':sha(b),'cargo_output_links':meta.st_nlink,'installed_links':dest.stat().st_nlink}
                pin(dest,installed);need(installed['installed_links']==1,'single-link installed copy')
            else:
                stderr,_=read(out/(step['name']+'.stderr'),8<<20)
                for line in stderr.decode().splitlines():
                    if re.search(r'\bPASS\s+\[',line):tests.append(line.split()[-1])
                need(len(tests)==len(set(tests))==5 and set(tests)==set(p['expected_tests']),'exact5 unique passed tests')
        verify_sources(source,manifest);verify_sources(Path(p['formatted_source_root']),previous)
        prior_after=prior_build_observation(p);write(out/'PRIOR_BUILD_OBSERVATION_AFTER.json',prior_after)
        need(prior_after==prior_before,'same historical record and absent old binary after build')
        pin(Path(installed['path']),installed)
        for tool in p['toolchain_files']:pin(Path(tool['path']),tool,128<<20)
        result.update(passed=True,all_source_files_verified=684,source_manifest_sha256=sha(mraw),
            source_bytes=total,binary=installed,passed_tests=tests,main_build_invocations=1,
            filtered_test_build_invocations=1,old_installed_binary_unchanged=None,
            old_installed_binary_missing_before_and_after=True,prior_binary_recovered=False,
            historical_build_record_preserved=True)
        code=0
    except BaseException as exc:
        error={'repr':repr(exc),'traceback':traceback.format_exc()}
        if child is not None and child.poll() is None:os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=5)
    finally:
        if group is not None:write(out/'CGROUP_AFTER.json',group_cost(group))
        if lock is not None:os.close(lock)
    result.update(error=error,steps=steps,protocol_sha256=args.sha256,wall_seconds=time.monotonic()-START,
        parent_CPU_seconds=time.process_time(),per_process_CPU_hard_seconds=1200,
        cgroup_CPU_accounting_file='CGROUP_AFTER.json',automatic_retry=False,
        partial_counts_are_completed_or_explicitly_started_lower_bounds=True)
    write(out/'BUILD_RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True);return code
if __name__=='__main__':raise SystemExit(main())
