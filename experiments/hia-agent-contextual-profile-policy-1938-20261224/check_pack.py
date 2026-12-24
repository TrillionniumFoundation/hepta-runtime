"""Verify additive offline agent example. Never invokes MCP or runtime dispatch."""
import hashlib,json,subprocess,sys
from pathlib import Path
hepta,runtime,pack=map(Path,sys.argv[1:4]);hepta=hepta.resolve();runtime=runtime.resolve();pack=pack.resolve()
manifest=json.loads((pack/'MANIFEST.json').read_text())
def git(repo,*args):return subprocess.check_output(['git','-C',str(repo),*args])
def sha(b):return hashlib.sha256(b).hexdigest()
assert git(hepta,'rev-parse','HEAD').decode().strip()==manifest['hepta_exact_commit']
assert git(hepta,'rev-parse','HEAD^{tree}').decode().strip()==manifest['hepta_exact_tree']
assert not git(hepta,'status','--porcelain')
assert git(runtime,'rev-parse',manifest['runtime_exact_commit']+'^{tree}').decode().strip()==manifest['runtime_exact_tree']
registry_raw=git(hepta,'show',manifest['hepta_exact_commit']+':docs/HIA_LANGUAGE_REGISTRY.json')
catalog_raw=git(runtime,'show',manifest['runtime_exact_commit']+':src/mcp/hia_tool_catalog.json')
registry=json.loads(registry_raw);catalog=json.loads(catalog_raw)
assert sha(registry_raw)==manifest['registry_file_sha256'] and registry['registry_sha256']==manifest['registry_internal_sha256']
assert sha(catalog_raw)==manifest['runtime_catalog_wire_sha256']==registry['mcp']['catalog_sha256']
assert set(registry['mcp']['tool_names'])==set(manifest['tool_names'])=={t['name'] for t in catalog['tools']} and len(catalog['tools'])==12
for name,p in manifest['files'].items():
 raw=(pack/name).read_bytes();assert len(raw)==p['bytes'] and sha(raw)==p['sha256']
 if name!='policy.o':assert raw==git(hepta,'show',manifest['hepta_policy_exact_commit']+':experiments/hia-native-cfg-context-policy-20261224/'+name)
sys.path.insert(0,str(hepta))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_runtime import execute_program
from hepta.hia_program_native import emit_program_machine
core=assemble_program((pack/'profile_policy.hepta').read_bytes())
obj=emit_program_machine(core).object_bytes;assert obj==(pack/'policy.o').read_bytes()
rows=[]
for x in json.loads((pack/'PORTABLE_CONTEXT_INPUTS.json').read_text()):
 actual=execute_program(core,'choose_profile',x['args_u64'])
 assert actual['status']=='returned' and actual['result']==x['expected_index']
 rows.append({'profile':x['profile'],'context':x['context'],'actual_stock_vm_index':actual['result'],'expected':x['expected_index']})
report={'schema':'hepta.runtime.detached-context-policy-pack-check.v1','actual_core_sha256':core.sha256,'actual_stock_direct_object_sha256':sha(obj),'actual_catalog_exact':True,'actual_tool_name_count':len(catalog['tools']),'actual_portable_vm_cases':len(rows),'actual_results':rows,'native_target_executed':False,'MCP_or_business_owner_called':False,'runtime_service_qualified':False,'production_activated':False}
(pack/'CHECK_SUMMARY.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(report)
