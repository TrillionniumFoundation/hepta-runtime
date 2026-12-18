"""Enable the original linker's existing parent-death guard before freeze."""
from pathlib import Path
import hashlib,json
root=Path(__file__).resolve().parent
sha=lambda b:hashlib.sha256(b).hexdigest()
praw=(root/'DESKTOP_PROTOCOL_FOR_REVIEW.json').read_bytes()
assert sha(praw)=='63c7475ab8052885ed46747cb7648493a2261d059f57aa76568d489438fd64ff'
protocol=json.loads(praw)
old=(root/'qualify_reachability.py').read_bytes()
assert sha(old)=='3bf08a1065a87fbaece5ab740696b7964b9636405989653961c49bcfe601f796'
assert not (root/'qualification-v1').exists()
with (root/'old_primary/qualify_reachability.py').open('xb') as f:f.write(old)
needle="linker=protocol['linker_path'],timeout_seconds=30,command_log=command_log)"
replacement="linker=protocol['linker_path'],timeout_seconds=30,command_log=command_log,\n            parent_death_guard=True)"
text=old.decode();assert text.count(needle)==1
new=text.replace(needle,replacement).encode()
(root/'qualify_reachability.py').write_bytes(new)
protocol['schema']='hepta.weight.hia-positive-reachability-protocol.v3'
protocol['linker_supervision']={
 'parent_death_guard':True,
 'existing_guard_module':'hepta/hia_agent_exec.py',
 'existing_guard_module_sha256':'05ff21ed82659d6830450e1d000dbbd7f72f5baf65b5d3b0725638fcb864b93b',
 'guard_behavior':'set Linux parent-death SIGKILL, verify original parent PID, then exec the pinned linker in the same PID',
 'reason':'fixed clang_capture starts a separate linker session; outer process-group timeout alone does not terminate that detached linker on Python death',
 'linker_call_deadline_seconds':30,
 'new_HIA_algorithm_or_input_change':False}
protocol['migration']['guard_only_wrapper_change']={
 'path':'qualify_reachability.py','before_sha256':sha(old),'after_sha256':sha(new),
 'change':'only add parent_death_guard=True to compile_program_machine'}
for row in protocol['source_files']:
 b=(root/row['path']).read_bytes()
 row['bytes']=len(b);row['sha256']=sha(b)
b=Path(__file__).read_bytes()
protocol['source_files'].append({'path':Path(__file__).name,'bytes':len(b),'sha256':sha(b)})
raw=(json.dumps(protocol,sort_keys=True,indent=2)+'\n').encode();digest=sha(raw)
with (root/'DESKTOP_PROTOCOL_FOR_REVIEW_v3.json').open('xb') as f:f.write(raw)
execution=json.loads((root/'DESKTOP_EXECUTION_FOR_REVIEW.json').read_bytes())
execution['schema']='hepta.weight.hia-positive-reachability-execution.v3'
execution['protocol_sha256']=digest;execution['command_argv'][-1]=digest
execution['preconditions'][-1]='copy DESKTOP_PROTOCOL_FOR_REVIEW_v3 bytes to PROTOCOL_FROZEN.json without alteration'
with (root/'DESKTOP_EXECUTION_FOR_REVIEW_v3.json').open('x') as f:json.dump(execution,f,sort_keys=True,indent=2);f.write('\n')
print(json.dumps({'protocol_sha256':digest,'source_files':len(protocol['source_files']),
 'qualifier_sha256':sha(new),'HIA_source_unchanged':True,'cases_unchanged':388,
 'HIA_compile_calls':0,'HIA_native_calls':0}),flush=True)
