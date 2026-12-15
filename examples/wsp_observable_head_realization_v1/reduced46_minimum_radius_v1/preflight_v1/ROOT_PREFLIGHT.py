"""Root byte/profile readiness only. No scientific modules or arrays decoded."""
from pathlib import Path
import hashlib,json,os,platform,resource,signal,stat,sys,time,shutil
import importlib.metadata
root=Path('/dev/shm/wsp_5177_reduced46_sourceprep_v1')
started=time.monotonic(); cpu=time.process_time()
resource.setrlimit(resource.RLIMIT_AS,(192*1024*1024,)*2)
resource.setrlimit(resource.RLIMIT_CPU,(15,)*2)
signal.alarm(20)
p=json.loads((root/'ROOT_PREFLIGHT_INPUT.json').read_text())
def pin(path):
    path=Path(path)
    if path.is_symlink() or not path.is_file(): raise ValueError('ordinary pinned file required')
    h=hashlib.sha256(); n=0
    with path.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):
            n+=len(b); h.update(b)
    return {'bytes':n,'sha256':h.hexdigest()}
def same(path,expected):
    actual=pin(path)
    if actual!=expected:raise ValueError('byte pin mismatch '+str(path))
    return actual
observed={}
src=Path(p['source_root'])
for name,expected in p['expected_files'].items():
    observed['source/'+name]=same(src/name,expected)
profile=p['profile']
observed['Python']=same(Path(sys.executable).resolve(),profile['python_elf'])
assert sys.version==profile['python']
assert platform.machine()==profile['machine']=='x86_64'
assert list(platform.libc_ver())==profile['libc'] and sys.byteorder=='little'
versions={n:importlib.metadata.version(n) for n in profile['package_versions']}
assert versions==profile['package_versions']
for f in profile['native_files']+p['inputs']:
    observed[f['path']]=same(f['path'],{'bytes':f['bytes'],'sha256':f['sha256']})
assert not Path(p['output_root']).exists()
assert shutil.disk_usage(root).free>=67108864
r={'schema':'reduced46-root-byte-readiness-actual-v1','status':'PASS_BYTES_PROFILE_OUTPUT_ABSENCE',
   'files':observed,'source_files':len(p['expected_files']),'python':sys.version,
   'package_metadata':versions,'affinity_available':sorted(os.sched_getaffinity(0)),
   'output_absent':True,'free_bytes':shutil.disk_usage(root).free,
   'science_imports':0,'numeric_decodes':0,'LP_model_DP_native_calls':0,
   'wall_seconds':time.monotonic()-started,'CPU_seconds':time.process_time()-cpu}
raw=(json.dumps(r,sort_keys=True,separators=(',',':'))+'\n').encode()
fd=os.open(root/'ROOT_PREFLIGHT_RESULT.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
print(raw.decode(),end='')
