"""Public-only build and source custody; never reads a checkpoint or private graph."""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import time

CORE=Path('qualification/renewal_affine_ray_envelope_20261130')
PROBE=CORE/'src/bin/native_incremental_probe.rs'
OUT=Path(os.environ['RUNNER_TEMP'])/'hepta-incremental-original-probe-build'
OUT.mkdir(exist_ok=False)
TARGET=Path(os.environ['RUNNER_TEMP'])/'hepta-incremental-build-target'
os.environ['CARGO_TARGET_DIR']=str(TARGET)
os.environ['RUSTFLAGS']=''
os.environ['CARGO_ENCODED_RUSTFLAGS']=''
os.environ.pop('RUSTC_WRAPPER',None)
START=time.monotonic()
COMMANDS=[]

def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def record(path,x):
 with path.open('x') as f:json.dump(x,f,sort_keys=True,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())

def command(name,argv,wall):
 begin=time.monotonic();expired=False
 with (OUT/(name+'.stdout')).open('xb') as out,(OUT/(name+'.stderr')).open('xb') as err:
  p=subprocess.Popen(argv,stdout=out,stderr=err,start_new_session=True)
  while True:
   pid,status,u=os.wait4(p.pid,os.WNOHANG)
   if pid:break
   if time.monotonic()-begin>wall or time.monotonic()-START>720:
    try:os.killpg(p.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    expired=True;pid,status,u=os.wait4(p.pid,0);break
   time.sleep(.05)
  p.returncode=os.waitstatus_to_exitcode(status)
 value={'name':name,'argv':argv,'exit_code':p.returncode,'leader_reaped':pid==p.pid,
   'timed_out':expired,'waited_cpu_seconds':u.ru_utime+u.ru_stime,'wall_seconds':time.monotonic()-begin,
   'timeout_descendant_cleanup':'UNKNOWN' if expired else 'normal command exit; build is not a scientific owner qualification'}
 COMMANDS.append(value);record(OUT/(name+'.external.json'),value)
 if expired or p.returncode:raise RuntimeError(name+' failed; no implicit retry')

result={'schema':'hepta-native-incremental-public-build-v1','status':'FAILED',
 'git_source':os.environ['EXPECTED_SOURCE'],'private_inputs':0,'model_calls':0,'DP_calls':0,'unit_tests':0}
try:
 command('checkout_identity',['git','rev-parse','HEAD'],10)
 if (OUT/'checkout_identity.stdout').read_text().strip()!=result['git_source']:raise ValueError('exact commit')
 command('toolchain',['rustup','toolchain','install','1.95.0','--profile','minimal','--component','rustfmt'],300)
 command('compiler_identity',['rustup','run','1.95.0','rustc','-vV'],10)
 command('format',['rustup','run','1.95.0','rustfmt','--edition','2021',str(PROBE)],60)
 command('format_diff',['git','diff','--name-only'],10)
 if set((OUT/'format_diff.stdout').read_text().splitlines())-{str(PROBE)}:raise ValueError('format changed another source')
 command('build',['cargo','+1.95.0','build','--locked','--release','--manifest-path',str(CORE/'Cargo.toml'),'--bin','native_incremental_probe'],300)
 names=['src/bin/native_incremental_probe.rs','src/lib.rs','src/incremental.rs','src/enclosure.rs','src/joint.rs','Cargo.toml','Cargo.lock']
 files={str(CORE/n):(CORE/n).read_bytes() for n in names}
 files['src/mcp/weight_semantic/fixed_dyadic.rs']=Path('src/mcp/weight_semantic/fixed_dyadic.rs').read_bytes()
 for name,b in files.items():
  p=OUT/'sources'/name;p.parent.mkdir(parents=True,exist_ok=True)
  with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
 binary=TARGET/'release/native_incremental_probe'
 raw=binary.read_bytes()
 with (OUT/'native_incremental_probe').open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
 result.update(status='COMPLETE_PUBLIC_BUILD',executable=pin(raw),source_files={k:pin(v) for k,v in files.items()},
  formatted_probe=pin(PROBE.read_bytes()),format_source_requires_review_and_git_readback_before_private_execution=True)
except BaseException as exc:
 result['error']={'type':type(exc).__name__,'message':str(exc)}
finally:
 result.update(commands=COMMANDS,wall_before_final_record=time.monotonic()-START,
  wrapper_cpu_cumulative_before_final=resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime)
 record(OUT/'BUILD_RESULT.json',result)
 members={}
 for p in sorted(OUT.rglob('*')):
  if p.is_file():members[p.relative_to(OUT).as_posix()]=pin(p.read_bytes())
 record(OUT/'FILES.json',members)
print(json.dumps({'status':result['status'],'source':result['git_source']}),flush=True)
raise SystemExit(0 if result['status']=='COMPLETE_PUBLIC_BUILD' else 1)
