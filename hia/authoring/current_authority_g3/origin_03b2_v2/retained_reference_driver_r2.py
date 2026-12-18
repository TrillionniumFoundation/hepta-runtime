"""Run the source-bound current authority historical Rust reference gate."""
from pathlib import Path
import hashlib,json,os,signal,subprocess,sys,time,traceback
os.umask(0o022)
AUTHOR, OUTPUT = sys.argv[1:]
assert AUTHOR == 'f2d8ac37c4a669dcfd78d76052b44d6a1e12c5e1'
out = Path(OUTPUT)
assert out.is_absolute() and out.parent.resolve(strict=True) == out.parent
out.mkdir(mode=0o700)
PYTHON = '/home/qq/hia-root-a205-cold/full-ci-prerequisites-v1/venv/bin/python'
HEPTA = '/home/qq/hia-root-a205-cold/Hepta-main-03b2'
CHAIN = '/home/qq/hia-root-a205-cold/current-main-03b2-v1'
SERIAL = Path('/home/qq/hia-current-service-a205-v2/authority-serial-f5cf6faf-03b2-r1')
KERNEL = Path('/home/qq/hia-current-service-a205-v2/authority-native-f5cf6faf-03b2-r4')
RUNTIME = 'f5cf6fafabdd3355f4145bb950c7a80f2ac85ebc'
TREE = '7f32f8bbd94cbdfe173f1a6b8d1b1abcb51e8559'
author = out / 'author-repository'
pin = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
record = {'schema':'hia-current-authority-historical-reference-driver.v1','status':'RUNNING',
    'runtime_commit':RUNTIME,'runtime_tree':TREE,'author_commit':AUTHOR,
    'hepta_commit':'03b2e88c5c4b512d72331cc9870909ef59ea5556','hepta_tree':'fba47fd1fb257411a68c8f3f0ae3f29716151ae4',
    'pid':os.getpid(),'parent_pid':os.getppid(),'pgid':os.getpgid(0),'commands':[],
    'historical_rust_target':'d3d75c30719db966b004756f610007a7c723729e',
    'original_build_deadline_seconds':300,'original_replay_deadline_seconds':60,'expected_original_rows':243,
    'current_rust_replay_qualified':False,'production_activated':False,'whole_public_runtime_qualified':False}

def publish():
    temporary=out/'DRIVER_REPORT.tmp'
    with temporary.open('wb') as stream:
        stream.write((json.dumps(record,indent=2,sort_keys=True)+'\n').encode());stream.flush();os.fsync(stream.fileno())
    temporary.replace(out/'DRIVER_REPORT.json')

def command(label,argv,deadline,extra_env=None):
    start=time.monotonic();row={'label':label,'command':argv,'timeout_seconds':deadline,'started':False,'timed_out':False}
    record['commands'].append(row)
    environment=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',GIT_TERMINAL_PROMPT='0',GIT_OPTIONAL_LOCKS='0',PATH='/home/qq/.cargo/bin:'+os.environ.get('PATH',''))
    environment.update(extra_env or {})
    with (out/(label+'.stdout')).open('xb') as stdout,(out/(label+'.stderr')).open('xb') as stderr:
        child=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,env=environment,start_new_session=True)
        row.update(started=True,pid=child.pid,pgid=child.pid,parent_pid=os.getpid());publish()
        try:code=child.wait(timeout=deadline)
        except subprocess.TimeoutExpired:
            row['timed_out']=True;os.killpg(child.pid,signal.SIGKILL);code=child.wait(timeout=3)
        row.update(returncode=code,elapsed_seconds=time.monotonic()-start)
    for name in ('stdout','stderr'):row[name]={'path':label+'.'+name,**pin((out/(label+'.'+name)).read_bytes())}
    publish();print(json.dumps({key:row[key] for key in ('label','returncode','elapsed_seconds')}),flush=True)
    assert code==0 and not row['timed_out'],label

def identity(root):
    def git(*args):return subprocess.check_output(['git','--no-replace-objects','-C',str(root),*args],env=dict(os.environ,GIT_NO_LAZY_FETCH='1',GIT_OPTIONAL_LOCKS='0'),timeout=30)
    assert not git('status','--porcelain=v1','--untracked-files=all')
    return {'commit':git('rev-parse','HEAD').decode().strip(),'tree':git('rev-parse','HEAD^{tree}').decode().strip()}

start=time.monotonic()
try:
    argv=Path('/proc/self/cmdline').read_bytes().split(b'\0');raw=argv[argv.index(b'-c')+1] if b'-c' in argv else Path(__file__).read_bytes()
    (out/'DRIVER_SOURCE.py').write_bytes(raw);record['driver_source']=pin(raw);publish()
    assert identity(KERNEL/'repository')==identity(SERIAL/'repository')=={'commit':RUNTIME,'tree':TREE}
    assert identity(Path(HEPTA))=={'commit':record['hepta_commit'],'tree':record['hepta_tree']}
    command('author-clone',['git','clone','--no-hardlinks','--no-checkout','--single-branch','--depth=1','file://'+str(SERIAL/'author-repository'),str(author)],120)
    command('author-origin',['git','-C',str(author),'remote','set-url','origin','https://github.com/TrillionniumFoundation/hepta-runtime.git'],30)
    command('author-fetch',['git','-C',str(author),'fetch','--no-tags','--depth=1','--filter=blob:none','origin',AUTHOR],120)
    command('author-checkout',['git','-C',str(author),'checkout','--detach',AUTHOR],120)
    before_author=identity(author);assert before_author=={'commit':AUTHOR,'tree':'b3ce3a0ce07e00258c28577327d7a1d7fc6f924f'};record['author_source']=before_author
    command('strict-source-controls',[PYTHON,'-I','-B',str(author/'hia/authoring/current_authority_g3/test_reference_readback.py')],60,
        {'HIA_REFERENCE_CONTROL_RUNTIME':str(KERNEL/'repository/hia'),'HIA_REFERENCE_CONTROL_ORIGINAL':str(author/'hia')})
    qualifier=author/'hia/authoring/current_authority_g3/run_reference.py';qualifier_raw=qualifier.read_bytes()
    assert pin(qualifier_raw)=={'bytes':25181,'sha256':'ea0affe740b54e9c60bf9a94458073ab6cf743248673f0e04e56f5a349c23d0a'}
    assert qualifier_raw==subprocess.check_output(['git','--no-replace-objects','-C',str(author),'show',AUTHOR+':hia/authoring/current_authority_g3/run_reference.py'],timeout=30)
    (out/'CAPTURED_QUALIFIER.py').write_bytes(qualifier_raw);record['actual_captured_qualifier']={'path':str(qualifier),**pin(qualifier_raw)}
    bootstrap=('import sys\np='+repr(str(qualifier))+'\nr='+repr(qualifier_raw)+'\nsys.argv=[p,*sys.argv[1:]]\ng={"__name__":"__main__","__file__":p,"__package__":None,"__spec__":None}\nexec(compile(r,p,"exec",dont_inherit=True),g)\n')
    command('actual-reference',[PYTHON,'-I','-B','-c',bootstrap,
        '--runtime',str(KERNEL/'repository/hia'),'--kernel-runtime',str(KERNEL/'repository/hia'),'--serial-runtime',str(SERIAL/'repository/hia'),
        '--hepta',HEPTA,'--cold',CHAIN+'/cold.json','--output',str(out/'reference'),
        '--expected-runtime-commit',RUNTIME,'--expected-runtime-tree',TREE,'--expected-hepta-commit',record['hepta_commit'],'--expected-hepta-tree',record['hepta_tree'],
        '--producer-commit',AUTHOR,'--compiler-profile','native/public_hia_service_compiler_03b2_v2.json','--g3-baseline',CHAIN+'/modular-chain','--g3-generations',CHAIN+'/recursive-bool-generations',
        '--serial-capture',str(SERIAL/'serial'),'--serial-receipt-sha256','953aa9b2bce029b620b2284d2503784bc73f9b9ccaaaee8b2c060d9d321730d4',
        '--kernel-capture',str(KERNEL/'packing'),'--kernel-receipt-sha256','f816bbb684dfe4ec92df72fa6618a4c2511673df60d9cd08c605ca577c06ef95',
        '--serial-driver',str(SERIAL/'DRIVER_REPORT.json'),'--serial-driver-sha256','917a88befa2d737681d26ee21e77e863c426fd5258d747d8f050d694f525b40f',
        '--packing-driver',str(KERNEL/'DRIVER_REPORT.json'),'--packing-driver-sha256','0c3ebb518374c789e46e1722041e7f1834c20b348d300600389ebc6f515a5828',
        '--serial-producer-commit','59a3ded13661333d63f4a3cbd25a7e2c9c796f19','--packing-producer-commit','095b1b01c1ee162b509afd48941cc9ff15258634','--registry-cache','/home/qq/.cargo/registry'],3600)
    raw=(out/'reference/QUALIFICATION.json').read_bytes();value=json.loads(raw)
    assert value['status']=='COMPLETE_ORIGINAL_RUST_DIFFERENTIAL_PASS' and value['original_rows']==243 and value['scope']['current_rust_replay_qualified'] is False
    assert identity(KERNEL/'repository')==identity(SERIAL/'repository')=={'commit':RUNTIME,'tree':TREE}
    assert identity(Path(HEPTA))=={'commit':record['hepta_commit'],'tree':record['hepta_tree']} and identity(author)==before_author
    record.update(status='PASS',qualification={'path':'reference/QUALIFICATION.json',**pin(raw)},historical_reference_replayed=True)
except BaseException:
    record.update(status='FAIL',error=traceback.format_exc());raise
finally:
    record['elapsed_seconds']=time.monotonic()-start;publish();print(json.dumps({'status':record['status'],'elapsed_seconds':record['elapsed_seconds']}),flush=True)

