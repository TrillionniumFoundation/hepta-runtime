"""Detached offline two-stage source-profile + exact ABI evidence projection.
Neither selection grants execution, registration, installation or owner authority."""
import gzip,hashlib,importlib.util,json
from pathlib import Path
HERE=Path(__file__).resolve().parent
RUNTIME_COMMIT='223620ce28450ce0d634302d5b6032830d5ed396';RUNTIME_TREE='e208c94e8be07df5cc97615b31d618dd5264b522';RUNTIME_PREFIX='experiments/hia-native-workflow-selector-v3-1789-20261224/'
HEPTA_ABI_COMMIT='0835ce808745800d5eee459e85677302842e4745';HEPTA_ABI_TREE='d850b986057def541a2129cb326d3b4387e9753f';HEPTA_ABI_PREFIX='experiments/hia-context-abi-selection-v2-1549-20261224/'
ABI_FILES={'manifest_v2.py':'783d4ae30ef5cd586d7107000accb696e4b3714439521bbb66eb0a776d12772f','manifest.json.gz':'e1985f589dd5d8e73dc0c90c6d4a755d851efe0a81106d4815a4f0bd1df6000f','selector_v2.hepta':'37c413a9bb2000713e4901bd9be9b336e4d7b42c3fb0a8a45bc6a23c7878db4f','query_v2.py':'1514b2e9d2859ea2c8e392f79d5a54aaba9156999c35f2a0deecdec3dd145a51','actual/PUBLIC_REPORT.json.gz':'72c701c110de9cc57579b254c7d0f052b338a5706aa17b9670f05d186ffb86a2'}
TARGET_SCOPE={('x86_64-unknown-linux-gnu','source_local_observed'):('x64_sysv_native','x64'),('aarch64-unknown-linux-gnu','source_emulated_observed'):('a64_aapcs_qemu_guest','a64')}
RUNTIME_MASK=(1<<64)-1
INDEX_SHA="508cea421abf98ea99306e60f77907c5931b94a2a8994fe84d21377e9ba8e303"
def req(x,m):
 if not x:raise ValueError(m)
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(x):return sha(canonical(x))
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def mod(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def load_inputs(runtime,abi,v1,reports,pressure_controls,unified_artifacts):
 runtime,abi,v1=map(Path,(runtime,abi,v1));pins=json.loads((HERE/'runtime-input-pins.json').read_bytes())
 req(sha((HERE/'runtime-input-pins.json').read_bytes())=='b83bc35bf087d16f2ee878a2109482d02153ab94297a78593a707d2b276252db','immutable runtime pin list')
 for f,p in pins.items():
  b=(runtime/f).read_bytes();req(sha(b)==p['sha256'] and blob(b)==p['git_blob'] and len(b)==p['bytes'],'exact prior runtime blob '+f)
 for f,h in ABI_FILES.items():req(sha((abi/f).read_bytes())==h,'exact ABI selector v2 blob '+f)
 source=json.loads((runtime/'MANIFEST.json').read_bytes());protocol=json.loads((runtime/'PROTOCOL.json').read_bytes());req(len(source['profiles'])==34 and sum(len(p['artifacts']) for p in source['profiles'])==116 and len(protocol['tokens'])==69 and not source['registered_or_installed'] and not source['production'] and protocol['manifest_sha256']==sha((runtime/'MANIFEST.json').read_bytes()),'exact prior runtime source catalogue')
 abi_module=mod('abi_manifest_v2_exact',abi/'manifest_v2.py');v1_module,v1_manifest=abi_module.load_v1(v1);abi_manifest=abi_module.load_manifest(abi/'manifest.json.gz');req(len(abi_manifest['rows'])==116 and canonical(abi_manifest['rows'][:110])==canonical(v1_manifest['rows']) and abi_module.source(v1_module,abi_manifest)==(abi/'selector_v2.hepta').read_bytes(),'exact v2 ABI row and source identity')
 prior_reports={};byfamily={}
 for r in abi_manifest['rows']:
  fam=r['family'];ref=r['prior_report']
  if fam in byfamily:req(byfamily[fam]==ref,'consistent original family receipt')
  else:byfamily[fam]=ref
 req(set(reports)==set(byfamily),'exact eight original report families')
 for fam,ref in byfamily.items():
  b=Path(reports[fam]).read_bytes();raw=gzip.decompress(b);req(sha(b)==ref['gzip_sha256'] and sha(raw)==ref['raw_sha256'] and blob(b)==ref['git_blob'],'exact original family terminal receipt '+fam);prior_reports[fam]=json.loads(raw)
 req(sha(Path(pressure_controls).read_bytes())==abi_manifest['pressure_report']['pressure_controls_sha256'],'exact pressure isolation controls')
 profiles={p['profile']:p for p in source['profiles']};req(len(profiles)==34 and all(not p['ordinary_default'] and not p['physical'] and not p['installed'] for p in profiles.values()),'no ordinary/installed old profiles')
 # Four explicitly related source profiles only. New physical evidence stays separate.
 artifact_paths={'unified.py':'experiments/hia-detached-unified-numeric-1549-20261224/unified.py','semantic.py':'experiments/hia-detached-unified-numeric-1549-20261224/semantic.py','README.md':'experiments/hia-detached-unified-numeric-1549-20261224/README.md','unified_x64_report':'experiments/hia-detached-unified-numeric-1549-20261224/actual/PUBLIC_REPORT.json.gz','unified_a64_report':'experiments/hia-detached-unified-numeric-1549-20261224/actual-a64/PUBLIC_REPORT.json.gz'}
 req(set(unified_artifacts)==set(artifact_paths),'exact five unified source candidate artifacts')
 for suffix in ('x64','a64'):
  p=profiles['unified_numeric_'+suffix];arts={a['path']:a for a in p['artifacts']}
  for k in ('unified.py','semantic.py','README.md','unified_'+suffix+'_report'):
   b=Path(unified_artifacts[k]).read_bytes();a=arts[artifact_paths[k]];req(sha(b)==a['sha256'] and len(b)==a['bytes'],'exact runtime candidate artifact '+k)
  p=profiles['typed_scalar_abi_'+suffix];a=[a for a in p['artifacts'] if a['path']==byfamily['scalar']['path']];req(len(a)==1 and a[0]['sha256']==byfamily['scalar']['gzip_sha256'],'exact scalar candidate terminal artifact relation')
 bindings=[];receipts={}
 for r in abi_manifest['rows']:
  fam=r['family'];target=r['target'];suffix='x64' if target=='x64_sysv_native' else 'a64';short=suffix;p=profiles[('typed_scalar_abi_' if fam=='scalar' else 'unified_numeric_')+suffix];rr=prior_reports[fam]['reports'][r['fixture']];t=rr['targets'][short]
  req(sha(rr['unified_typed_source'].encode())==r['source_sha256'] and digest(rr['raw_projection'])==r['raw_projection_sha256'] and rr['raw_projection']['generated_core_sha256']==r['raw_core_sha256'] and rr['raw_projection']['generated_source_sha256']==r['raw_source_sha256'] and digest(t)==r['target_evidence_sha256'] and sha(t['receipt'].encode())==r['target_receipt_sha256'] and t['adapter_packet']==r['adapter_packet'] and t['raw_binding']['object']==r['raw_object'],'exact row original raw/physical target receipt')
  req(t['checked_guest_exit']==0 and t['actual_typed_C_calls']>0 and t['actual_ABI_probe_calls']>0 and not t['physical_A64'] and not r['ordinary_admission'] and not r['installed'],'actual prior scope only')
  relation='exact_prior_typed_scalar_report_artifact' if fam=='scalar' else 'same_exact_unified_logical_source_grammar_and_raw_carrier_not_prior_physical_qualification'
  bindings.append({'route_id':r['id'],'contract_sha256':r['contract_sha256'],'source_candidate':p['profile'],'source_candidate_sha256':digest(p),'relation':relation,'prior_report':r['prior_report'],'physical_evidence_target':target,'source_sha256':r['source_sha256'],'raw_projection_sha256':r['raw_projection_sha256'],'target_evidence_sha256':r['target_evidence_sha256']})
  receipts[r['id']]={'raw_projection':rr['raw_projection'],'physical_target_receipt':t}
 index={'schema':'hepta.runtime.audit.offline-abi-source-projection.v1','runtime_commit':RUNTIME_COMMIT,'runtime_tree':RUNTIME_TREE,'runtime_manifest_sha256':protocol['manifest_sha256'],'hepta_abi_commit':HEPTA_ABI_COMMIT,'hepta_abi_tree':HEPTA_ABI_TREE,'hepta_abi_manifest_sha256':abi_module.MANIFEST_SHA,'source_profiles':[{'profile':p['profile'],'profile_sha256':digest(p),'associated_route_ids':[b['route_id'] for b in bindings if b['source_candidate']==p['profile']]} for p in source['profiles']],'bindings':bindings,'registered_or_installed':False,'not_execution_authority':True}
 req(len(bindings)==116 and len([p for p in index['source_profiles'] if p['associated_route_ids']])==4 and sum(b['relation']=='exact_prior_typed_scalar_report_artifact' for b in bindings)==24,'exact relationship population')
 return source,protocol,abi_manifest,v1_manifest,abi_module,v1_module,index,receipts
class OfflineABIProjection:
 def __init__(self,runtime,source,protocol,abi,v1,abi_module,v1_module,index,receipts,profile_mask,abi_selector):
  req(digest(abi)==abi_module.MANIFEST_SHA and digest(v1)==v1_module.MANIFEST_SHA and digest(index)==INDEX_SHA,'immutable ABI/source relation input identity')
  req(set(receipts)=={r['id'] for r in abi['rows']},'complete exact original receipt rows')
  for row in abi['rows']:
   r=receipts[row['id']];req(digest(r['raw_projection'])==row['raw_projection_sha256'] and digest(r['physical_target_receipt'])==row['target_evidence_sha256'],'exact original raw/physical receipt input identity')
  # Copy checked immutable values: caller mutations to returned or original
  # dictionaries must not alter the selector's later evidence custody.
  self.am=abi_module;self.vm=v1_module;self.native_abi=abi_selector
  self.v1=json.loads(canonical(v1));self.rows={r['id']:json.loads(canonical(r)) for r in abi['rows']};self.links={r['route_id']:json.loads(canonical(r)) for r in index['bindings']};self.receipts={i:json.loads(canonical(r)) for i,r in receipts.items()}
  self.old=mod('runtime_v3_projection_exact',Path(runtime)/'native_projection.py').Projection(Path(runtime)/'MANIFEST.json',Path(runtime)/'PROTOCOL.json',profile_mask)
 def query(self,purpose,target,scope,requires=None,limits=None,abi_request=None):
  # Preserve prior 34-profile discovery exactly when no ABI request supplied.
  old=self.old.query(purpose,target,scope,requires,limits)
  if abi_request is None:return old
  def refuse(code):return {'status':code,'route_id':0,'default_selection':None,'registered_or_installed':False,'not_execution_authority':True,'ordinary_admission':False}
  if old is None:return refuse('REFUSED_PRIOR_SOURCE_QUERY')
  if (target,scope) not in TARGET_SCOPE or purpose!='numeric':return refuse('REFUSED_ABI_TARGET_OR_SOURCE_SCOPE')
  q=abi_request;base={'source_candidate','family','operation','argument_shapes','result_shape','contract_sha256'}
  if type(q) is not dict or any(type(q.get(k)) is not str for k in base-{'argument_shapes'}) or type(q.get('argument_shapes')) is not list or any(type(s) is not str for s in q['argument_shapes']):return refuse('REFUSED_ABI_REQUEST_SHAPE')
  family=q['family'];args=q['argument_shapes'];rshape=q['result_shape'];op=q['operation'];candidate=q['source_candidate'];contract=q['contract_sha256'];abi_target,suffix=TARGET_SCOPE[target,scope]
  if family=='stack_pressure':
   if set(q)!=base|{'logical_arity','selected_physical_indices'} or type(q['logical_arity']) is not int or type(q['selected_physical_indices']) is not list or any(type(i) is not int for i in q['selected_physical_indices']):return refuse('REFUSED_EXPLICIT_PRESSURE_MAPPING')
   hits=[k for k,p in self.am.PRESSURE.items() if (p['operation'],p['argument_shapes'],p['result_shape'],p['logical_arity'],p['selected_physical_indices'])==(op,args,rshape,q['logical_arity'],q['selected_physical_indices'])]
   if len(hits)!=1:return refuse('REFUSED_LOGICAL_PHYSICAL_ARITY_OR_MAPPING')
   key=self.am.pressure_key(self.v1,abi_target,hits[0])
  else:
   if set(q)!=base:return refuse('REFUSED_UNLISTED_LEGACY_PRESSURE_METADATA')
   try:key=self.vm.key(abi_target,family,op,args,rshape)
   except (ValueError,KeyError):return refuse('REFUSED_ABI_PHYSICAL_SHAPE')
  try:d=self.am.limbs(contract)
  except ValueError:return refuse('REFUSED_ABI_CONTRACT_SHA256')
  profiles=[p for p in old['profiles'] if p['profile']==candidate]
  if len(profiles)!=1:return refuse('REFUSED_SOURCE_CANDIDATE_NOT_MATCHED')
  # Exact independent closed ABI native selector. No Python fallback selection.
  rid=self.native_abi(key,*d)
  if rid==0:return refuse('REFUSED_NATIVE_ABI_EXACT_CONTRACT')
  if type(rid) is not int or rid not in self.rows:return refuse('REFUSED_NATIVE_ABI_UNKNOWN_RESULT')
  row=self.rows[rid];link=self.links[rid]
  if (row['key'],row['contract_sha256'],row['target'],row['family'],row['operation'],row['argument_shapes'],row['result_shape'])!=(key,contract,abi_target,family,op,args,rshape):return refuse('REFUSED_NATIVE_ABI_RESULT_MISMATCH')
  if family=='stack_pressure' and (row['logical_arity']!=q['logical_arity'] or row['selected_physical_indices']!=q['selected_physical_indices']):return refuse('REFUSED_NATIVE_ABI_PRESSURE_MAPPING_MISMATCH')
  if candidate!=link['source_candidate'] or digest(profiles[0])!=link['source_candidate_sha256']:return refuse('REFUSED_SOURCE_CANDIDATE_RELATION')
  receipt=self.receipts[rid]
  if digest(receipt['raw_projection'])!=row['raw_projection_sha256'] or digest(receipt['physical_target_receipt'])!=row['target_evidence_sha256']:return refuse('REFUSED_ORIGINAL_RECEIPT_IDENTITY')
  return json.loads(canonical({'status':'EXACT_OFFLINE_SOURCE_AND_PHYSICAL_ABI_EVIDENCE_ONLY','route_id':rid,'source_candidate':profiles[0],'relationship':link,'abi_contract':row,'raw_projection':receipt['raw_projection'],'physical_target_receipt':receipt['physical_target_receipt'],'default_selection':None,'ordinary_admission':False,'registered_or_installed':False,'not_execution_authority':True}))
