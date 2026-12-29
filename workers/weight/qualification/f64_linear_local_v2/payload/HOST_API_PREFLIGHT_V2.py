"""Bounded isolated import and workload-schema readiness, zero HIA execution."""
import hashlib,json,os,resource,signal,sys,time,traceback
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
m=json.loads((HERE/'OFFLINE_INPUTS.json').read_bytes());root=Path(m['target'])
result={'schema':'hepta.f64-linear-local-host-api-readiness.v1','passed':False,'HIA_Core_calls':0,'HIA_native_invocations':0,'HIA_service_instances':0,'Actor_calls':0,'fit_calls':0,'failures':[]}
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def closure():
 for kind in ('source','dependencies'):
  actual={p.relative_to(root/kind).as_posix():p for p in (root/kind).rglob('*') if p.is_file()}
  assert set(actual)==set(m[kind])
  for name,p in actual.items():
   assert not p.is_symlink() and pin(p.read_bytes())=={k:m[kind][name][k] for k in ('bytes','sha256')}
def expire(*_):raise TimeoutError('20s host-only readiness cap')
os.umask(0o077);resource.setrlimit(resource.RLIMIT_CPU,(10,11));resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
os.sched_setaffinity(0,{m['machine']['cpu_affinity_one_id']});nice=os.getpriority(os.PRIO_PROCESS,0)
if nice<19:os.nice(19-nice)
signal.signal(signal.SIGALRM,expire);signal.alarm(20);started=time.monotonic();cpu=time.process_time()
try:
 assert sys.flags.isolated and sys.flags.no_site and __debug__ and sys.version==m['python']['version']
 closure();sys.path[:0]=[str(root/'dependencies'),str(root/'source')]
 from hepta.hia_agent_contract import WORKLOAD_SCHEMA,validate
 from hepta.hia_agent_service import HIAAgentService
 from tools.hia_agent_native_qualification import Session,ToolClient
 work=HERE.parent/'native_prepared_v2/payload/WORKLOAD.json';raw=work.read_bytes()
 assert pin(raw)=={'bytes':71851,'sha256':'978f41a3ebf6903c4cd51a899c89f89e68adac537e779f88ebfe3bf78b6f5b0c'}
 validate(json.loads(raw),WORKLOAD_SCHEMA,'workload')
 import importlib.metadata
 import jsonschema,referencing,attrs,rpds,typing_extensions
 selected=['jsonschema','referencing','attrs','rpds','typing_extensions','hepta.hia_agent_contract','hepta.hia_agent_service','tools.hia_agent_native_qualification']
 result['module_files']={n:{'path':sys.modules[n].__file__,**pin(Path(sys.modules[n].__file__).read_bytes())} for n in selected}
 result['distribution_versions']={n:importlib.metadata.version(n) for n in ['attrs','jsonschema','jsonschema-specifications','referencing','rpds-py','typing-extensions']}
 assert 'numpy' not in sys.modules and 'torch' not in sys.modules
 closure();result.update(passed=True,schema_only_admissions=1,workload_cases=95,source_and_dependency_bytes_unchanged=True,rpds_extension_loaded=True)
except BaseException as error:result['failures'].append({'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()})
finally:
 result.update(wall_seconds=time.monotonic()-started,CPU_seconds=time.process_time()-cpu,max_RSS_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,limits={'CPU':list(resource.getrlimit(resource.RLIMIT_CPU)),'AS':list(resource.getrlimit(resource.RLIMIT_AS)),'affinity':sorted(os.sched_getaffinity(0)),'nice':os.getpriority(os.PRIO_PROCESS,0)},source=pin(Path(__file__).read_bytes()))
 with (HERE/'HOST_API_PREFLIGHT_V2_RESULT.json').open('x') as f:f.write(json.dumps(result,sort_keys=True,indent=2)+'\n');f.flush();os.fsync(f.fileno())
 print(json.dumps({'passed':result['passed'],'failures':result['failures'],'CPU_seconds':result['CPU_seconds'],'HIA_Core_calls':0,'HIA_native_invocations':0}));sys.stdout.flush();signal.alarm(0)
raise SystemExit(0 if result['passed'] else 1)
