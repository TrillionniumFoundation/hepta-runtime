"""Bind restored immutable inputs to the actual desktop compiler environment."""
from pathlib import Path
import hashlib,json,sys
root=Path(__file__).resolve().parent
sha=lambda b:hashlib.sha256(b).hexdigest()
old_raw=(root/'old_primary_PROTOCOL_reconstructed_final.json').read_bytes()
assert sha(old_raw)=='fdfbda13b35b4e74ee39c5d88f90945b5ad6fb78eeee182b34acfc02b88c8f60'
old=json.loads(old_raw)
for row in old['source_files']:
 b=(root/row['path']).read_bytes()
 assert len(b)==row['bytes'] and sha(b)==row['sha256'],row['path']
for row in old['compiler_files']:
 b=(root/'compiler_snapshot'/row['path']).read_bytes()
 assert len(b)==row['bytes'] and sha(b)==row['sha256'],row['path']
profile=json.loads((root/'DESKTOP_READONLY_PROFILE.json').read_bytes())
assert profile['python_path']==sys.executable=='/usr/bin/python3'
assert sha(Path(sys.executable).read_bytes())==profile['python_sha256']
assert sha(Path(profile['linker_path']).read_bytes())==profile['linker_sha256']
prep=json.loads((root/'DESKTOP_PREPARATION_RESULT.json').read_bytes())
assert prep['passed'] and prep['old_primary_manifest_byte_identical']
assert not (root/'qualification-v1').exists()
# Preserve the recovered original document bytes, then clarify only limits.
historical=root/'old_primary'
historical.mkdir(exist_ok=False)
for name in ('ABI_FROZEN_CANDIDATE.json','BOUNDS_AND_CORRECTNESS_ZH.md'):
 b=(root/name).read_bytes()
 (historical/name).write_bytes(b)
abi=json.loads((root/'ABI_FROZEN_CANDIDATE.json').read_bytes())
abi['native_compiler_and_qualification_limits']={
 'cpu_seconds_per_process':60,'wall_seconds':90,'memory_bytes_per_process':512<<20,
 'cpu_affinity':1,'linker_timeout_seconds':30,'termination_grace_seconds':2,
 'aggregate_process_group_cpu_budget_claimed':False}
(root/'ABI_FROZEN_CANDIDATE.json').write_text(json.dumps(abi,indent=2)+'\n')
bounds=(root/'BOUNDS_AND_CORRECTNESS_ZH.md').read_text()
old_scope='实际资格另受单 CPU、60 CPU 秒、512 MiB、90 秒外部墙钟限制。'
new_scope='实际资格受单 CPU affinity、每进程 60 CPU 秒及每进程 512 MiB 限制；ld 另有 30 秒调用期限，整个资格进程组有 90 秒外部墙钟限制和 2 秒终止宽限。不声称进程组总 CPU 预算为 60 秒。'
assert bounds.count(old_scope)==1
(root/'BOUNDS_AND_CORRECTNESS_ZH.md').write_text(bounds.replace(old_scope,new_scope))
protocol=dict(old)
protocol['schema']='hepta.weight.hia-positive-reachability-protocol.v2'
protocol['python_path']=profile['python_path']
protocol['python_sha256']=profile['python_sha256']
protocol['linker_path']=profile['linker_path']
protocol['linker_sha256']=profile['linker_sha256']
protocol['resources']={'cpu_seconds_per_process':60,'address_space_bytes_per_process':512<<20,
 'cpu_affinity_count':1,'outer_wall_seconds':90,'termination_grace_seconds':2,
 'native_call_cap':400,'exact_native_calls_planned':388,'linker_timeout_seconds':30,
 'aggregate_process_group_cpu_budget_claimed':False}
protocol['resource_interpretation']='The launcher cpu_seconds field and RLIMIT_CPU(60,60) denote per-process CPU, including separately inherited linker limits. The linker also has a 30-second call deadline. GNU timeout bounds the whole launched process group to 90 wall seconds plus 2 seconds termination grace; one CPU affinity is inherited. No aggregate 60-second CPU claim.'
protocol['migration']={'reason':'primary execution host lost temporary filesystem before any HIA compile or native invocation',
 'old_primary_protocol_sha256':sha(old_raw),
 'all_12_old_source_and_input_manifest_pins_recovered_exactly_before_documentation_clarification':True,
 'documentation_only_changes':['ABI_FROZEN_CANDIDATE.json','BOUNDS_AND_CORRECTNESS_ZH.md'],
 'old_real_manifest_sha256':'782438bca7aed16b4f4a3f64ba881a015d5145e7aa16251a78a6488e4cbcf223',
 'compiler_unique_files':52,'old_fixture_payloads':66,
 'desktop_profile_sha256':sha((root/'DESKTOP_READONLY_PROFILE.json').read_bytes()),
 'scientific_archive_restoration_receipt':'/tmp/wsp2a7-repair161-unpack-v1/RESTORATION.json',
 'new_Actor_or_value_DP_calls':0,'previous_HIA_compile_calls':0,'previous_HIA_native_calls':0}
protocol['source_files']=[]
for row in old['source_files']:
 b=(root/row['path']).read_bytes()
 protocol['source_files'].append({'path':row['path'],'bytes':len(b),'sha256':sha(b)})
for name in ('prepare_recovery_assets.py','prepare_saved_inputs.py','prepare_desktop_protocol.py'):
 b=(root/name).read_bytes()
 protocol['source_files'].append({'path':name,'bytes':len(b),'sha256':sha(b)})
raw=(json.dumps(protocol,sort_keys=True,indent=2)+'\n').encode()
with (root/'DESKTOP_PROTOCOL_FOR_REVIEW.json').open('xb') as f:f.write(raw)
digest=sha(raw)
execution={'schema':'hepta.weight.hia-positive-reachability-execution.v2',
 'protocol_sha256':digest,'host':'desktop','working_directory':str(root),
 'command_argv':['/usr/bin/timeout','--signal=TERM','--kill-after=2s','90s',
 '/usr/bin/python3','-I','-B',str(root/'launch_qualification.py'),digest],
 'outer_h_process_timeout_seconds':100,
 'preconditions':['root final source/protocol review','exact public Git freeze',
 'copy DESKTOP_PROTOCOL_FOR_REVIEW bytes to PROTOCOL_FROZEN.json without alteration'],
 'HIA_compile_calls_before_freeze':0,'HIA_native_calls_before_freeze':0}
with (root/'DESKTOP_EXECUTION_FOR_REVIEW.json').open('x') as f:
 json.dump(execution,f,sort_keys=True,indent=2);f.write('\n')
print(json.dumps({'protocol_sha256':digest,'protocol_bytes':len(raw),'source_files':len(protocol['source_files']),
 'compiler_files':len(protocol['compiler_files']),'old_all_12_pins_exact':True,
 'new_actor_or_value_DP_calls':0,'HIA_compile_calls':0,'HIA_native_calls':0}),flush=True)
