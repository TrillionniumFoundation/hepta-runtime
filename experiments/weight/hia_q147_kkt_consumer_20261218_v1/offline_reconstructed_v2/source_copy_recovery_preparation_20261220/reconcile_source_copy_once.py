"""Reconcile a known stopped source copy; preserve its records and use its unused formatter budget."""
import base64,difflib,hashlib,json,os,resource,signal,stat,subprocess,sys,time,traceback,zipfile
from pathlib import Path
START=time.monotonic()
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(v):return (json.dumps(v,sort_keys=True,indent=2,ensure_ascii=False)+"\n").encode()
def need(v,m):
    if not v:raise ValueError(m)
def signature(s):return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink,s.st_mode)
def read(p,cap,expected=None,expected_links=1):
    p=Path(p);a=p.lstat();need(stat.S_ISREG(a.st_mode) and a.st_nlink==expected_links and a.st_size<=cap,'regular pinned-link bounded '+str(p))
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd);need(signature(a)==signature(before),'same opened file')
        with os.fdopen(fd,'rb',closefd=False) as f:b=f.read(cap+1)
        after=os.fstat(fd)
    finally:os.close(fd)
    need(signature(before)==signature(after)==signature(p.lstat()) and len(b)==a.st_size,'unchanged file '+str(p))
    if expected is not None:need(sha(b)==expected,'SHA '+str(p))
    return b
def write(p,b):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    if not isinstance(b,bytes):b=enc(b)
    with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
    os.chmod(p,0o600);return {'path':str(p),'bytes':len(b),'sha256':sha(b)}
def safe(s):
    p=Path(s);need(not p.is_absolute() and len(s)<256 and not any(x in ('','..','.') for x in s.split('/')),'relative source name')
    return p
def pin(p,rel):
    b=read(p,8<<20);return {'path':rel,'bytes':len(b),'sha256':sha(b)}
def main():
    raw=base64.b64decode(sys.argv[1],validate=True);need(sha(raw)==sys.argv[2],'exact preparation protocol')
    p=json.loads(raw);need(p['schema']=='hepta.q147-kkt-consumer.source-copy-recovery.v1','schema')
    driver=sys.orig_argv[sys.orig_argv.index('-c')+1].encode()
    need(sha(driver)==p['driver_sha256'],'actual -c driver bytes')
    need(len(raw)<=32768 and len(sys.argv)>=4 and len(sys.argv)<=20 and all(len(a)<=60000 for a in sys.argv[3:]),'bounded exact source packet arguments')
    packet_raw=base64.b64decode(''.join(sys.argv[3:]),validate=True)
    need(len(packet_raw)<=1048576,'bounded source packet')
    need(len(packet_raw)==p['packet']['bytes'] and sha(packet_raw)==p['packet']['sha256'],'source packet')
    packet=json.loads(packet_raw)
    resource.setrlimit(resource.RLIMIT_CPU,(30,30));resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
    resource.setrlimit(resource.RLIMIT_FSIZE,(16<<20,16<<20));os.sched_setaffinity(0,{0});signal.setitimer(signal.ITIMER_REAL,max(.001,95-(time.monotonic()-START)));os.umask(0o077)
    root=Path(p['root']);need(str(root)=='/home/qian-qi/.local/state/hepta-research/wsp601614-q147-kkt-consumer-20261218-v2' and root.resolve()==root and root.is_dir(),'same exclusive original root')
    fs=os.statvfs(root.parent);need(fs.f_bavail*fs.f_frsize>=64*1024*1024,'minimum preparation free bytes')
    original_attempt=p['original_attempt']
    need(original_attempt['terminal_exit_code']==-14 and original_attempt['formatter_invocations']==0,'known terminated unformatted attempt')
    read(root/'CLAIM.json',4096,original_attempt['claim_sha256'])
    read(root/'PROTOCOL_FROZEN.json',32768,original_attempt['protocol_sha256'])
    read(root/'PREPARE_DRIVER.py',32768,original_attempt['driver_sha256'])
    need(read(root/'SOURCE_PACKET_FROZEN.json',1048576)==packet_raw,'same original nine-source packet')
    for name in ('FORMAT_INTENT.json','rustfmt.stdout','rustfmt.stderr','UNFORMATTED_SOURCE_MANIFEST.json','BUILD_SOURCE_MANIFEST_FROZEN.json','PREPARATION_RESULT.json','unformatted','formatted'):
        need(not os.path.lexists(root/name),'no formatter or later preparation marker '+name)
    recovery=root/'source-copy-reconciliation-v1';recovery.mkdir(mode=0o700,exist_ok=False)
    write(recovery/'CLAIM.json',{'protocol_sha256':sha(raw),'pid':os.getpid(),'original_attempt':original_attempt,'automatic_retry':False})
    write(recovery/'DRIVER.py',driver);write(recovery/'PROTOCOL_FROZEN.json',raw)
    result={'passed':False,'formatter_invocations':0,'new_compile':0,'new_tests':0,'new_native':0,'new_Actor':0,'protocol_sha256':sha(raw),'automatic_retry':False,
        'original_attempt_retained':True,'original_terminal_exit_code':-14,'original_formatter_invocations':0,'known_copy_failure_reconciliation':True}
    child=None
    child_bootstrap="import os,sys,ctypes,signal; p=int(sys.argv[1]); c=ctypes.CDLL(None,use_errno=True); r=c.prctl(1,signal.SIGKILL,0,0,0); assert r==0 and os.getppid()==p; os.execv(sys.argv[2],sys.argv[2:])"
    try:
        base=Path(p['base_source_root'])
        mraw=read(p['base_manifest_path'],262144,p['base_manifest_sha256']);m=json.loads(mraw);files=m['all_source_files']
        need(len(files)==678 and len({x['path'] for x in files})==678 and sum(x['bytes'] for x in files)==17953554,'complete original678 closure')
        read(p['rustfmt']['path'],8<<20,p['rustfmt']['sha256'],expected_links=p['rustfmt']['link_count'])
        need(read(root/'BASE_QUALIFIED_SOURCE_MANIFEST.json',262144)==mraw,'same original retained baseline manifest')
        dst=root/'runtime';need(dst.is_dir() and dst.resolve()==dst,'same existing partial source copy')
        prefix=files[:532];need(p['copied_prefix_count']==len(prefix)==532,'exact observed copied prefix')
        actual=[]
        for directory,dirs,names in os.walk(dst,followlinks=False):
            for name in dirs:need(not (Path(directory)/name).is_symlink(),'no linked source directory')
            actual.extend(str((Path(directory)/name).relative_to(dst)) for name in names)
        need(set(actual)=={f['path'] for f in prefix} and len(actual)==532,'same complete observed prefix without extra or missing files')
        observed=[pin(dst/f['path'],f['path']) for f in sorted(prefix,key=lambda x:x['path'])]
        need(sha(enc(observed))==p['partial_manifest_sha256'],'exact full present532 source readback')
        write(recovery/'PRESENT532_READBACK.json',observed)
        copied=0
        for index,f in enumerate(files):
            relative=safe(f['path']);b=read(base/relative,8<<20,f['sha256']);need(len(b)==f['bytes'],'base source extent')
            if index<532:need(read(dst/relative,8<<20)==b,'preserved original copied prefix')
            else:write(dst/relative,b);copied+=1
        need(copied==146,'only remaining146 baseline source files copied')
        result['newly_copied_baseline_files']=copied
        overlay=packet['source_files'];need(len(overlay)==9,'nine explicit Rust/JSON payload files')
        expected_new={'src/mcp/weight_q147_kkt.rs','src/mcp/weight_q147_kkt_data.rs','src/mcp/weight_q147_kkt_kernel.rs','src/mcp/weight_q147_kkt_tests.rs','src/mcp/weight_q147_kkt_problem.json','src/mcp/weight_q147_kkt_witness.json'}
        expected_override={'src/mcp/weight_artifact_cohort.rs','src/mcp/runtime/config.rs','src/mcp/server.rs'}
        need({f['path'] for f in overlay}==expected_new|expected_override,'exact nine overlay paths')
        old_paths={f['path'] for f in files};need(expected_override<=old_paths and not expected_new&old_paths,'six strictly new files and three prior overrides')
        for f in overlay:
            rel=safe(f['path']);b=f['content'].encode();need(sha(b)==f['sha256'] and len(b)==f['bytes'],'inline source pin')
            out=dst/rel
            if out.exists():need(out.is_file() and not out.is_symlink(),'owned isolated file')
            out.parent.mkdir(mode=0o700,parents=True,exist_ok=True);out.write_bytes(b);out.chmod(0o600)
        paths=[x['path'] for x in files]+sorted(expected_new)
        need(len(paths)==len(set(paths))==684,'new full closure684')
        modified=[x['path'] for x in packet['expected_unformatted_source']]
        need(len(modified)==9 and set(modified)==expected_new|expected_override,'exact nine reviewed source pins')
        rust_paths=[path for path in modified if path.endswith('.rs')]
        need(len(rust_paths)==7,'seven Rust files for one rustfmt invocation')
        for f in packet['expected_unformatted_source']:
            b=read(dst/safe(f['path']),262144,f['sha256']);need(len(b)==f['bytes'],'nine reconstructed unformatted sources')
            write(root/'unformatted'/f['path'],b)
        before=[pin(dst/path,path) for path in sorted(paths)]
        write(root/'UNFORMATTED_SOURCE_MANIFEST.json',{'all_source_files':before,'base_manifest_sha256':p['base_manifest_sha256']})
        write(root/'FORMAT_INTENT.json',{'ordinal':1,'maximum_formatter_invocations':1,'source_paths':rust_paths,'JSON_files_must_remain_exact':sorted(expected_new-set(rust_paths))})
        argv=[p['rustfmt']['path'],'--edition','2021','--config-path',str(dst/'rustfmt.toml')]+[str(dst/path) for path in rust_paths]
        result['formatter_invocations']=1;result['formatter_count_is_launch_attempt_bound']=True;result['formatter_argv']=argv
        with (root/'rustfmt.stdout').open('xb') as so,(root/'rustfmt.stderr').open('xb') as se:
            child_argv=[sys.executable,'-I','-S','-c',child_bootstrap,str(os.getpid()),*argv]
            child=subprocess.Popen(child_argv,cwd=dst,stdin=subprocess.DEVNULL,stdout=so,stderr=se,start_new_session=True)
            resource.setrlimit(resource.RLIMIT_CPU,(10,10))
            try:code=child.wait(timeout=max(.001,80-(time.monotonic()-START)))
            except subprocess.TimeoutExpired:
                os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=5);raise
        result['formatter_exit_code']=code;need(code==0,'rustfmt single invocation')
        result['formatter_count_is_launch_attempt_bound']=False
        read(p['rustfmt']['path'],8<<20,p['rustfmt']['sha256'],expected_links=p['rustfmt']['link_count'])
        after=[pin(dst/path,path) for path in sorted(paths)]
        changed=[a['path'] for a,b in zip(before,after) if a!=b]
        need(set(changed)<=set(rust_paths),'formatter did not alter JSON or prior unrelated source')
        old={x['path']:x for x in files}
        need(all(f==old[f['path']] for f in after if f['path'] not in modified),'all unchanged original source pins')
        manifest={'schema':'hepta.q147-kkt-consumer.build-source-closure.v2','all_source_files':after,
            'base_git_commit':m['base_git_commit'],'base_manifest_sha256':p['base_manifest_sha256'],
            'unformatted_review_git_commit':p['review_commit'],'formatter_invocations':1,'new_compile':0,'new_tests':0,'new_native':0,'new_Actor':0,
            'original_source_copy_failure':p['original_attempt'],'source_copy_recovery_protocol_sha256':sha(raw)}
        mp=write(root/'BUILD_SOURCE_MANIFEST_FROZEN.json',manifest)
        diffs=[]
        for path in modified:
            new=read(dst/path,262144);write(root/'formatted'/path,new)
            original=read(base/path,262144) if path in old else b''
            diffs.extend(difflib.unified_diff(original.decode().splitlines(True),new.decode().splitlines(True),fromfile='a/'+path,tofile='b/'+path))
        write(root/'SOURCE_DIFF.patch',''.join(diffs).encode())
        need(sha(read(root/'CLAIM.json',4096))==original_attempt['claim_sha256'],'original failure claim retained unchanged')
        need(sha(read(root/'PROTOCOL_FROZEN.json',32768))==original_attempt['protocol_sha256'],'original failed protocol retained unchanged')
        write(root/'DESIGN_AND_VALIDATION_ZH.md',packet['design'].encode())
        write(root/'VALIDATION_PROTOCOL_DRAFT.json',packet['validation'])
        result.update(passed=True,all_original_source_files_verified=678,new_full_source_files=684,
            source_manifest_sha256=mp['sha256'],source_bytes=sum(x['bytes'] for x in after),format_changed_paths=changed,
            base_source_unchanged=all(sha(read(base/f['path'],8<<20))==f['sha256'] for f in files),
            formatted_source_pins=[f for f in after if f['path'] in modified])
        need(result['base_source_unchanged'],'prior qualified tree remained unchanged')
    except BaseException as e:
        result.update(error=repr(e),traceback=traceback.format_exc())
        if child is not None and child.poll() is None:
            os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=5)
    result.update(wall_seconds=time.monotonic()-START,parent_CPU_seconds=time.process_time(),
        child_usage_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime)
    write(root/'PREPARATION_RESULT.json',result)
    print(json.dumps(result,sort_keys=True),flush=True)
    return 0 if result['passed'] else 1
if __name__=='__main__':raise SystemExit(main())
