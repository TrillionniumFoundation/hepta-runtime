"""Bound the unique qualification; caller supplies the Git-frozen protocol SHA."""
from pathlib import Path
import hashlib,json,os,resource,runpy,sys
root=Path(__file__).resolve().parent
raw=(root/'PROTOCOL_FROZEN.json').read_bytes()
if len(sys.argv)!=2 or hashlib.sha256(raw).hexdigest()!=sys.argv[1]:
    raise SystemExit('frozen protocol identity required')
protocol=json.loads(raw)
if (root/'qualification-v1').exists():raise SystemExit('qualification already attempted')
removed=sorted(k for k in os.environ if k.startswith('HEPTA_HIA_'))
for key in removed:del os.environ[key]
resource.setrlimit(resource.RLIMIT_CPU,(60,60))
resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
os.sched_setaffinity(0,{max(os.sched_getaffinity(0))})
os.nice(15);sys.dont_write_bytecode=True
attempt={'protocol_sha256':sys.argv[1],'cleared_selector_names':removed,
         'cpu_affinity':sorted(os.sched_getaffinity(0)),'cpu_seconds':60,
         'address_space_bytes':512<<20,'new_actor_or_value_calls':0}
with (root/'LAUNCH_ATTEMPT.json').open('x') as f:
    json.dump(attempt,f,sort_keys=True,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
runpy.run_path(str(root/'qualify_reachability.py'),run_name='__main__')
