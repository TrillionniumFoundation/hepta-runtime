import base64, hashlib, json, os, stat, subprocess, sys, time, traceback, types, zlib
from pathlib import Path
OUT=Path('/home/qq/hia-worker-report-seven-image-ffce-h-r1')
AUTHOR_SEED=Path('/home/qq/hia-worker-request-five-owner-ffce-h-r1/author')
AUTHOR='3e9eb2b8991660302d4d58e1254c55103304120f'
AUTHOR_TREE='5221c6e01619af58865eba5c9b74de4cc83d14a6'
RUNTIME=Path('/home/qq/hia-slot-result-ordinary-provider-ffce-h-r1/repository')
INSTRUMENTED=Path('/home/qq/hia-slot-result-ordinary-provider-ffce-h-r1/instrumented')
ORIGINAL_OUT=RUNTIME.parent
TARGET='ffce39e100f3d6d1faae7868f36de835e13ecd9e'
TARGET_TREE='83afe9c8e142b3e931080639ec8490ac9a89eab9'
HEPTA_ROOT=Path('/home/qq/hia-root-a205-cold/current-a4a871-original-native-v1/repository')
HEPTA='a4a87186313f4fbc180702b8977ea5827d979536'
HEPTA_TREE='c8432e0d2ec2a905ebed4037813cea81f5aab1d4'
COLD=Path('/home/qq/hia-root-a205-cold/current-a4a871-original-native-v1/runner-temp/hia-cold.json')
COLD_PIN={'bytes':189681,'sha256':'0d4a7bf916ec163b46d27fcb3ed4fe67ebbfef234a73041be97ef1ee3b302788'}
BINARY_PIN={'bytes':12269344,'sha256':'9362e4e3a50a90fe12873f079fee3b09e81dda31f6b8e40e590e187c09b9ed0b'}
REPORT_PIN={'bytes':3661,'sha256':'c7b4405cec0d78f48ba9165a780a659eb4696c635c4a0c2baf6dba65f7769a48'}
CARGO_PIN={'bytes':550,'sha256':'02cf7a578c9ba6ca9571b41e2b38fe625b2ef7b2445f43fdf389ad4746744287'}
AUTHOR_DIR='hia/authoring/current_worker_report_provider_v1'
os.umask(0o022)
OUT.mkdir(mode=0o700,exist_ok=False)
(OUT/'DRIVER.py').write_text(SOURCE)
started=time.monotonic()
report={'schema':'hepta.runtime.worker-request-report-seven-image-native-driver.v1','status':'STARTED',
    'runtime':{'commit':TARGET,'tree':TARGET_TREE},'author':{'commit':AUTHOR,'tree':AUTHOR_TREE},
    'hepta':{'commit':HEPTA,'tree':HEPTA_TREE},'automatic_retry':False,
    'new_Rust_compilation_claimed':False,'whole_runtime_replaced':False,
    'production_activated':False,'MCP_qualified':False,'SSH_qualified':False,
    'durable_controller_qualified':False,'sealed_keeper_qualified':False,
    'whole_worker_native':False,'selected_helper_count':7}
git_env=dict(os.environ,GIT_NO_REPLACE_OBJECTS='1',GIT_TERMINAL_PROMPT='0',
    GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull,GIT_NO_LAZY_FETCH='1',
    PYTHONDONTWRITEBYTECODE='1',LC_ALL='C')
def require(value,message):
    if not value:raise ValueError(message)
def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def git(root,*args):
    return subprocess.check_output(['/usr/bin/git','--no-replace-objects','-c','core.hooksPath=/dev/null',
        '-c','core.fsmonitor=false','-C',str(root),*args],env=git_env,timeout=120)
def identity(info):
    return [info.st_dev,info.st_ino,info.st_mode,info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns]
def physical(path):
    path=Path(path);require(path.resolve(strict=True)==path,'canonical original path required')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1,'single ordinary original required')
        remaining=before.st_size+1;parts=[]
        while remaining:
            data=os.read(fd,min(remaining,1<<20))
            if not data:break
            parts.append(data);remaining-=len(data)
        raw=b''.join(parts)
        require(len(raw)==before.st_size and identity(before)==identity(os.fstat(fd))==identity(path.lstat()),
            'original bytes or physical identity changed')
        return raw,identity(before)
    finally:os.close(fd)
captured={}
def take(path,expected=None):
    path=Path(path);value=physical(path)
    require(expected is None or pin(value[0])==expected,'original receipt/source pin differs: '+str(path))
    require(captured.setdefault(path,value)==value,'original capture changed: '+str(path))
    return value[0]
def recheck():
    for path,value in captured.items():require(physical(path)==value,'captured original changed: '+str(path))
def snapshot(root,head,tree):
    require(git(root,'rev-parse','HEAD').decode().strip()==head
        and git(root,'rev-parse','HEAD^{tree}').decode().strip()==tree
        and not git(root,'status','--porcelain','--untracked-files=all'),'exact clean source tuple required')
    result={}
    for line in git(root,'ls-tree','-r','-z','HEAD').split(b'\0'):
        if not line:continue
        meta,name=line.split(b'\t',1);mode,kind,blob=meta.split()
        require(kind==b'blob' and mode in (b'100644',b'100755'),'ordinary complete source tree required')
        raw,stamp=physical(root/name.decode())
        require(hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==blob.decode()
            and bool(stamp[2]&0o111)==(mode==b'100755'),'source Git blob or executable mode differs')
        result[name.decode()]={'blob':blob.decode(),'mode':mode.decode(),**pin(raw),'physical':stamp}
    return result
def save():
    report['elapsed_seconds']=time.monotonic()-started
    (OUT/'REPORT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'status':report['status'],'phase':report.get('phase'),
        'elapsed_seconds':report['elapsed_seconds']},sort_keys=True),flush=True)
def run(name,argv,cwd,timeout,environment=None):
    began=time.monotonic();process=None;timed_out=False
    try:
        with (OUT/(name+'.stdout')).open('xb') as stdout,(OUT/(name+'.stderr')).open('xb') as stderr:
            process=subprocess.run(argv,cwd=cwd,env=environment or git_env,stdin=subprocess.DEVNULL,
                stdout=stdout,stderr=stderr,timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out=True;raise
    finally:
        row={'argv':argv,'cwd':str(cwd),'timeout_seconds':timeout,
            'elapsed_seconds':time.monotonic()-began,'timed_out':timed_out,
            'returncode':None if process is None else process.returncode,
            **{stream:pin((OUT/(name+'.'+stream)).read_bytes()) for stream in ('stdout','stderr')
                if (OUT/(name+'.'+stream)).exists()}}
        (OUT/(name+'.process.json')).write_text(json.dumps(row,sort_keys=True,indent=2)+'\n')
        report.setdefault('processes',{})[name]={key:value for key,value in row.items() if key!='argv'}
        save()
    require(process.returncode==0,'actual original gate failed: '+name)
def command(path):
    raw=take(path)
    encoded=base64.b85encode(zlib.compress(raw,9))
    code='import base64,zlib,sys;__file__='+repr(str(path))+';sys.argv[0]=__file__;exec(compile(zlib.decompress(base64.b85decode('+repr(encoded)+')),__file__,"exec",dont_inherit=True),globals())'
    return [sys.executable,'-I','-B','-c',code]
code=1;save()
try:
    require(os.statvfs(OUT).f_bavail*os.statvfs(OUT).f_frsize>1024**3,'isolated source/qualification space required')
    report['phase']='exact-author-source'
    run('clone-author',['/usr/bin/git','clone','--no-hardlinks','--depth=1',
        AUTHOR_SEED.as_uri(),str(OUT/'author')],OUT,120)
    author=OUT/'author'
    require(git(author,'rev-parse','HEAD').decode().strip()=='8cc1d681431ef788af551d0bf9c1418310af236e',
        'source seed changed')
    run('fetch-author',['/usr/bin/git','-C',str(author),'fetch','--no-tags','--depth=1',
        'https://github.com/TrillionniumFoundation/hepta-runtime.git',AUTHOR],OUT,120)
    run('checkout-author',['/usr/bin/git','-C',str(author),'checkout','--detach',AUTHOR],OUT,30)
    before={'author':snapshot(author,AUTHOR,AUTHOR_TREE),'runtime':snapshot(RUNTIME,TARGET,TARGET_TREE),
        'hepta':snapshot(HEPTA_ROOT,HEPTA,HEPTA_TREE)}
    (OUT/'SOURCE_BEFORE.json').write_text(json.dumps(before,sort_keys=True,separators=(',',':'))+'\n')
    take(COLD,COLD_PIN)
    prior_raw=take(ORIGINAL_OUT/'REPORT.json',REPORT_PIN)
    prior=json.loads(prior_raw);cargo_raw=take(ORIGINAL_OUT/'cargo-build.process.json',CARGO_PIN)
    cargo=json.loads(cargo_raw)
    require(prior['status']=='ORDINARY_PROVIDER_WORKER_SLOT_RESULT_PASS'
        and prior['target']==report['runtime'] and prior['hepta']==report['hepta']
        and prior['source_unchanged'] is True and prior['observer_binary']==BINARY_PIN
        and cargo['returncode']==0 and cargo['timed_out'] is False and cargo['timeout_seconds']==1800,
        'original compiled observer provenance differs')
    (OUT/'ORIGINAL_OBSERVER_REPORT.json').write_bytes(prior_raw)
    (OUT/'ORIGINAL_CARGO_BUILD.json').write_bytes(cargo_raw)
    binary=OUT/'original-provider.elf';binary.write_bytes(take(ORIGINAL_OUT/'original-provider.elf',BINARY_PIN))
    binary.chmod(0o700);take(binary,BINARY_PIN)
    report['original_observer']={'binary':BINARY_PIN,'producer_report':REPORT_PIN,'cargo_process':CARGO_PIN}
    root=author/AUTHOR_DIR
    run('source-controls',command(root/'source_controls.py')+['--output',str(OUT/'source-controls')],author,120)
    controls=json.loads(take(OUT/'source-controls'/'REPORT.json'))
    require(controls['status']=='SOURCE_CONTROLS_PASS' and controls['expected_tests']==controls['tests_run']==34
        and all(controls[key]==0 for key in ('errors','failures','skipped','expected_failures','unexpected_successes'))
        and controls['HIA_native_entries']==0,'complete strict source controls required')
    run('derive-check',command(root/'derive_consumer.py')+['--check'],author,30)
    report['phase']='fresh-seven-image-construction';save()
    run('prepare',command(root/'prepare.py')+['--runtime',str(RUNTIME),'--hepta',str(HEPTA_ROOT),
        '--hepta-commit',HEPTA,'--hepta-tree',HEPTA_TREE,'--cold',str(COLD),'--cold-sha256',COLD_PIN['sha256'],
        '--output',str(OUT/'construction')],author,600)
    construction=json.loads(take(OUT/'construction'/'REPORT.json'))
    require(construction['status']=='CONSTRUCTION_AND_INSTALLATION_MANIFEST_PASS'
        and construction['selected_helpers']==7 and construction['worker_control_report_and_wire_native'] is True and construction['source_unchanged'] is True,
        'new actual seven-image construction refused')
    report['phase']='original-ordinary-provider-worker';save()
    run('ordinary',command(root/'qualify.py')+['--runtime',str(RUNTIME),'--instrumented',str(INSTRUMENTED),
        '--binary',str(binary),'--hepta',str(HEPTA_ROOT),'--hepta-commit',HEPTA,'--hepta-tree',HEPTA_TREE,
        '--construction',str(OUT/'construction'),'--cold',str(COLD),'--output',str(OUT/'qualification')],author,1500)
    actual=json.loads(take(OUT/'qualification'/'REPORT.json'))
    require(actual['status']=='ORDINARY_PROVIDER_NATIVE_REQUEST_REPORT_AND_SLOT_PASS'
        and len(actual['worker_calls'])==45 and actual['complete_original_tools']==11
        and actual['complete_slot_snapshots']==4 and actual['report_refusals']==11
        and actual['source_unchanged'] is True and not actual.get('cleanup_errors')
        and actual['scope']['selected_helpers']==7 and actual['scope']['worker_control_report_and_wire_native'] is True
        and actual['scope']['request_JSON_canonical_digest_and_admission_native'] is True,
        'new actual ordinary consumer did not pass its complete original gate')
    recheck()
    after={'author':snapshot(author,AUTHOR,AUTHOR_TREE),'runtime':snapshot(RUNTIME,TARGET,TARGET_TREE),
        'hepta':snapshot(HEPTA_ROOT,HEPTA,HEPTA_TREE)}
    require(after==before,'complete source bytes or physical identities changed')
    (OUT/'SOURCE_AFTER.json').write_text(json.dumps(after,sort_keys=True,separators=(',',':'))+'\n')
    recheck()
    report.update(status='ORDINARY_PROVIDER_NATIVE_REQUEST_REPORT_AND_SLOT_PASS',phase='complete',
        actual_Worker_calls=45,complete_original_tools=11,complete_slot_snapshots=4,
        original_report_refusals=11,source_unchanged=True,
        construction=pin(take(OUT/'construction'/'REPORT.json')),
        qualification=pin(take(OUT/'qualification'/'REPORT.json')))
    code=0
except BaseException:
    report.update(status='FAIL',error=traceback.format_exc())
finally:save()
raise SystemExit(code)
