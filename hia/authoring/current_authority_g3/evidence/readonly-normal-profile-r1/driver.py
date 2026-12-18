from __future__ import annotations
import hashlib,json,os,stat,sys,time,traceback,types
from pathlib import Path

ROOT=Path('/home/qq/hia-current-service-a205-v2')
CAPTURE=ROOT/'readonly-capture-fe512d82-new-origin-r3/capture'
SOURCE_SHA='389e7c54f685cff1f745a965a1e6ab8fc6bdc8743f3e94def3ecf6f1e6769a22'
PROGRAM=ROOT/'readonly-semantics-4bdbd006-r3.py'
OUT=ROOT/'readonly-semantic-profile-fe512d82-4bdbd006-r1'
PINS={
 'program':{'bytes':51967,'sha256':'a555e8b6e07c007abd551da6f3b2503d608c603a645b1f8333c5d29406684cb8'},
 'common.py':{'bytes':3640,'sha256':'b7445a86586f215f06993988d286b5dc7a5f506be2f9f098e0c25146308c3c32'},
 'execution.py':{'bytes':8636,'sha256':'1fcbd73f03d22958bb9d9cc16399edd3c19116ecf7edf2a850abd8b810c22aaa'}}
ORIGINAL=CAPTURE/'runtime-source/tests/hia_native/public_authority_ci/owner-reference/tests/hia_native/caller_owner_export'

def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def stamp(x):return (x.st_dev,x.st_ino,x.st_mode,x.st_nlink,x.st_uid,x.st_gid,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
def read(path):
    path=Path(path).absolute()
    assert path.resolve(strict=True)==path
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        first=os.fstat(fd);assert stat.S_ISREG(first.st_mode) and first.st_nlink==1
        chunks=[]
        while chunk:=os.read(fd,1<<20):chunks.append(chunk)
        raw=b''.join(chunks)
        assert len(raw)==first.st_size and stamp(first)==stamp(os.fstat(fd))==stamp(path.lstat())
        return raw,stamp(first)
    finally:os.close(fd)
def module(name,path,raw):
    assert name not in sys.modules
    value=types.ModuleType(name);value.__file__=str(path);sys.modules[name]=value
    exec(compile(raw,str(path),'exec',dont_inherit=True),value.__dict__)
    return value
def put(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    with path.open('xb') as stream:stream.write(raw)
    return pin(raw)

assert sys.flags.isolated==1 and sys.dont_write_bytecode and not sys.flags.optimize
os.umask(0o022)
OUT.mkdir(mode=0o700,exist_ok=False)
began=time.monotonic();captured={};result={'schema':'hia.current-readonly-semantic-normal-read.v1',
 'status':'INCOMPLETE','author_commit':'4bdbd00664ed65ae6d28f48d2f62d38770de07b5',
 'source_sha256':SOURCE_SHA,'readonly_original_four_gates_executed':False,
 'original_mutations_executed':False,'new_native_or_rust_calls':0}
try:
    for name,path in [('program',PROGRAM),('common.py',ORIGINAL/'common.py'),('execution.py',ORIGINAL/'execution.py')]:
        raw,physical=read(path);assert pin(raw)==PINS[name]
        captured[name]=(path,raw,physical)
    source,physical=read(CAPTURE/'SOURCE.json');assert pin(source)['sha256']==SOURCE_SHA
    captured['SOURCE']=(CAPTURE/'SOURCE.json',source,physical)
    common=module('common',ORIGINAL/'common.py',captured['common.py'][1])
    execution=module('execution',ORIGINAL/'execution.py',captured['execution.py'][1])
    raw=captured['program'][1]
    diagnostic = """import cProfile,json,signal,traceback
from pathlib import Path
_profile=cProfile.Profile()
_profile_path=Path(%r)
_trace_path=Path(%r)
def _snapshot(signum=None,frame=None):
    _profile.disable()
    rows=[]
    for entry in _profile.getstats():
        code=entry.code
        name=code if type(code) is str else str(code.co_filename)+':'+str(code.co_firstlineno)+':'+code.co_name
        rows.append({'function':name,'calls':entry.callcount,'recursive_calls':entry.reccallcount,'inline_seconds':entry.inlinetime,'total_seconds':entry.totaltime})
    _profile_path.write_text(json.dumps(sorted(rows,key=lambda row:row['total_seconds'],reverse=True),indent=2)+'\\n')
    if frame is not None:_trace_path.write_text(''.join(traceback.format_stack(frame)))
    _profile.enable()
signal.signal(signal.SIGALRM,_snapshot)
signal.setitimer(signal.ITIMER_REAL,45)
_profile.enable()
""" % (str(OUT/'profile-at-45.json'),str(OUT/'stack-at-45.txt'))
    bootstrap='import sys\np='+repr(str(PROGRAM))+'\nr='+repr(raw)+'\nsys.argv=[p]+sys.argv[1:]\n'+diagnostic+'try:\n    exec(compile(r,p,"exec",dont_inherit=True),{"__name__":"__main__","__file__":p})\nfinally:\n    signal.setitimer(signal.ITIMER_REAL,0)\n    _snapshot()\n'
    compile(bootstrap,'<captured-normal-read-profile>','exec',dont_inherit=True)
    env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',PYTHONHASHSEED='0')
    receipt=execution.execute(OUT,'readonly-one',[sys.executable,'-I','-B','-c',bootstrap,
        '--capture',CAPTURE,'--source-sha256',SOURCE_SHA,'--phase','read'],cwd=OUT,env=env)
    output=common.read(OUT/'processes/readonly-one.stdout')
    evidence=json.loads(output)
    assert evidence['status']=='PASS' and evidence['source_sha256']==SOURCE_SHA
    result.update(status='DIAGNOSTIC_COMPLETED_NOT_QUALIFICATION',process=receipt,
        output=pin(output),semantic_result=evidence)
except BaseException:
    result['failure']=traceback.format_exc();raise
finally:
    for name,(path,raw,physical) in captured.items():
        actual,identity=read(path)
        if actual!=raw or identity!=physical:
            result['status']='INCOMPLETE';result.setdefault('source_changes',[]).append(name)
    result['elapsed_seconds']=time.monotonic()-began
    report=put(OUT/'RESULT.json',result)
    print(json.dumps({'status':result['status'],'elapsed_seconds':result['elapsed_seconds'],'report':report}),flush=True)
