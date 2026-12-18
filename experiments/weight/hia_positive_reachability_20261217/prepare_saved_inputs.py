from pathlib import Path
import hashlib,json,os,resource,runpy,sys,time,traceback
root=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-hia-positive-reachability-recovery-20261217-v1')
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha((root/'prepare_real_graphs.py').read_bytes())=='d50ba0be74f610e74dde482d998112bf619f44081bc07364219fe863d6c6335f'
assert sha((root/'reach_format.py').read_bytes())=='7ee0036cf61222361c97a78aca92e34166db9d7ac80f0bec647be9b30f3919a4'
assert not (root/'real_graphs').exists() and not (root/'DESKTOP_PREPARATION_RESULT.json').exists()
resource.setrlimit(resource.RLIMIT_CPU,(60,60));resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20));os.sched_setaffinity(0,{max(os.sched_getaffinity(0))});os.umask(0o077)
sys.dont_write_bytecode=True;sys.path.insert(0,str(root));start=time.monotonic()
try:
 runpy.run_path(str(root/'prepare_real_graphs.py'),run_name='__main__')
 raw=(root/'REAL_INPUTS_FROZEN.json').read_bytes()
 result={'passed':True,'manifest_bytes':len(raw),'manifest_sha256':sha(raw),'old_primary_manifest_byte_identical':sha(raw)=='782438bca7aed16b4f4a3f64ba881a015d5145e7aa16251a78a6488e4cbcf223'}
except BaseException as e:
 result={'passed':False,'exception':repr(e),'traceback':traceback.format_exc()}
result.update({'wall_seconds':time.monotonic()-start,'CPU_limit_scope':'60 seconds per process','new_actor_calls':0,'new_value_dp_calls':0,'new_worlds':0,'HIA_compile_calls':0,'HIA_native_calls':0})
(root/'DESKTOP_PREPARATION_RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result),flush=True)
raise SystemExit(0 if result['passed'] else 1)
