"""Single child execution with a persistent create-only intent and full exit cost."""
from pathlib import Path
import hashlib,json,os,resource,subprocess,sys,time
r=Path(__file__).resolve().parent
m=json.loads((r/'SOURCE_MANIFEST.json').read_text())
for n,p in m.items():
    b=(r/n).read_bytes();assert len(b)==p['bytes'] and hashlib.sha256(b).hexdigest()==p['sha256']
claim=Path('/workspace/scratch/4e1fca64878e/root_recovery_v5/qwen_spectral_claim');claim.mkdir(exist_ok=True)
with (claim/'INTENT.json').open('x') as f:json.dump({'event':'wsp4e1f-public-qwen-fixed-tensor-spectral-v1','automatic_retry':False,'sources':m},f,sort_keys=True)
(r/'actual').mkdir(exist_ok=False)
env=dict(os.environ)
for n in ('OPENBLAS_NUM_THREADS','OMP_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS'):env[n]='1'
t=time.monotonic()
with (r/'actual/stdout.log').open('xb') as out,(r/'actual/stderr.log').open('xb') as err:
    try:
        p=subprocess.run([sys.executable,'-I',str(r/'analyze_saved_tensors.py'),str(os.getpid())],stdout=out,stderr=err,env=env,timeout=50)
        code,status=p.returncode,'REAPED'
    except subprocess.TimeoutExpired:code,status=None,'TIMEOUT_CHILD_KILLED_AND_REAPED'
u=resource.getrusage(resource.RUSAGE_CHILDREN)
v={'status':status,'exit_code':code,'child_CPU_seconds':u.ru_utime+u.ru_stime,'child_max_RSS_bytes':u.ru_maxrss*1024,
   'launch_to_reaped_wall_seconds':time.monotonic()-t,'source_manifest':m}
b=(json.dumps(v,sort_keys=True,indent=2)+'\n').encode()
(r/'actual/OWNER_RESULT.json').write_bytes(b);(claim/'OWNER_RESULT.json').write_bytes(b)
print(json.dumps(v,sort_keys=True))
