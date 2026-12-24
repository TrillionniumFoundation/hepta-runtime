"""Read-only source-profile catalogue checks; no native operation/loader/admission."""
from pathlib import Path
import hashlib,json,sys
from discover import make,query,X64,A64
root,manifest,out=map(Path,sys.argv[1:4]);m=make(root);assert m==json.loads(manifest.read_bytes())
assert len(m['profiles'])==12 and len({p['profile'] for p in m['profiles']})==12
cases=[];purposes=sorted({p['purpose'] for p in m['profiles']})
for purpose in purposes:
 for target,scope in ((X64,'source_local_observed'),(A64,'source_emulated_observed')):
  expected=[p['profile'] for p in m['profiles'] if p['purpose']==purpose and p['target']==target]
  actual=query(m,purpose,target,scope)
  assert [p['profile'] for p in actual['profiles']]==expected and actual['default_selection'] is None and not actual['production']
  assert all(not p['ordinary_default'] and not p['installed_qualified'] for p in actual['profiles'])
  cases.append({'purpose':purpose,'target':target,'scope':scope,'returned':expected})
invalid=[('unknown',X64,'source_local_observed'),('pure_dag','x86_64-pc-windows-msvc','source_local_observed'),('pure_dag','aarch64-apple-darwin','source_emulated_observed'),('pure_dag','aarch64-linux-android','source_emulated_observed'),('pure_dag',A64,'source_local_observed'),('pure_dag',X64,'source_emulated_observed'),('pure_dag',A64,'physical'),('pure_dag',X64,'installed'),('pure_dag',X64,'default'),('pure_dag',X64,'production')]
for purpose,target,scope in invalid:assert query(m,purpose,target,scope) is None
for p in m['profiles']:
 for item in [p['source']]+p['evidence']:
  b=(root/item['path']).read_bytes();assert len(b)==item['bytes'] and hashlib.sha256(b).hexdigest()==item['sha256']
r={'schema':'hepta.runtime.audit.finite-machine-source-catalogue-check.v1','actual_catalogue_sha256':hashlib.sha256(manifest.read_bytes()).hexdigest(),'exact_hepta_commit':m['hepta_source_commit'],'exact_hepta_tree':m['hepta_source_tree'],'actual_queries':cases,'actual_explicit_absence':sum(not c['returned'] for c in cases),'actual_negative_queries':[{'purpose':p,'target':t,'scope':s,'returned':None} for p,t,s in invalid],'actual_source_and_evidence_path_checks':sum(1+len(p['evidence']) for p in m['profiles']),'actual_native_or_tool_execution':False,'installed_registered_mcp':False}
out.write_text(json.dumps(r,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:v for k,v in r.items() if k not in ('actual_queries','actual_negative_queries')}))
