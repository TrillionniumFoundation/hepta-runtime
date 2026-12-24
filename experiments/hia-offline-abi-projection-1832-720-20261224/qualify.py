"""Actual exact original Runtime source selector -> exact Hepta ABI selector -> original receipts."""
import argparse,ctypes,gzip,hashlib,json,os,shutil,subprocess,sys
from pathlib import Path
from projection import *
INDEX_SHA='508cea421abf98ea99306e60f77907c5931b94a2a8994fe84d21377e9ba8e303'
PROFILE_CORE='cc5a3a6718e054b687c66a9f89349ee7acf2461b4a4e2bb37e52358df7968abe';PROFILE_OBJECT='388306cdbbb521f363b90f4449a44559e3eb323db6eeb9bf18283593e44c10c5'
ABI_CORE='5fe60e493ff1937c514a73833938ac385e8a8806eca63beaed5d8032145e4936';ABI_OBJECT='841d6227063905aa3e1b5cd13a7968fd6c56e5deba09419cb82391aab55356de'
STOCK='50fa70272c8f5528172b644b21d3d5630890e451';STREE='7525e5bbc2edd81efe5c127950244954aa06df04'
def pin(b):return {'bytes':len(b),'sha256':sha(b)}
def main():
 p=argparse.ArgumentParser()
 for k in ('hepta','runtime-repo','runtime-v3','abi-v2','abi-v1','reports','pressure-controls','unified-artifacts','output'):p.add_argument('--'+k,type=Path,required=True)
 a=p.parse_args();core=a.hepta.resolve();out=a.output.resolve();runtime=a.runtime_v3.resolve();abi_path=a.abi_v2.resolve();repo=a.runtime_repo.resolve()
 req(not out.exists() and not out.is_relative_to(core) and not out.is_relative_to(repo) and shutil.disk_usage(out.parent).free>=int(3.5*(1<<30)),'fresh independent output/disk floor')
 def git(root,*v):return subprocess.check_output(['git','-C',str(root),*v])
 req(git(core,'rev-parse','HEAD').decode().strip()==STOCK and git(core,'rev-parse','HEAD^{tree}').decode().strip()==STREE and not git(core,'status','--short'),'exact clean Hepta stock')
 req(git(repo,'rev-parse',RUNTIME_COMMIT+'^{tree}').decode().strip()==RUNTIME_TREE,'exact immutable Runtime #720 source tree')
 pins=json.loads((HERE/'runtime-input-pins.json').read_bytes())
 for f in pins:req(git(repo,'show',RUNTIME_COMMIT+':'+RUNTIME_PREFIX+f)==(runtime/f).read_bytes(),'exact original Git object bytes '+f)
 source,protocol,abi,v1,am,vm,index,receipts=load_inputs(runtime,abi_path,a.abi_v1,json.loads(a.reports.read_bytes()),a.pressure_controls,json.loads(a.unified_artifacts.read_bytes()))
 req(sha(git(repo,'show',RUNTIME_COMMIT+':'+source['old_runtime_catalog']['path']))==source['old_runtime_catalog']['sha256'],'exact unchanged #720 own ordinary tool catalogue')
 req(sha(canonical(index))==INDEX_SHA and canonical(index)==gzip.decompress((HERE/'BRIDGE_INDEX.json.gz').read_bytes()),'exact bridge index deterministic rebuild')
 sys.path.insert(0,str(core))
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 from hepta.hia_program_runtime import execute_program
 from hepta.hia_program_selfhost import _sealed_executable
 from hepta.native_mapping_identity import verify_loaded_symbols
 from tools.check_hia_agent_schema_sources import _require_source_scope
 _require_source_scope();out.mkdir(mode=0o700)
 def compile_native(path,sym,hcore,hobj,arity):
  prog=assemble_program(path.read_bytes());req(prog.sha256==hcore,'exact previously observed Core '+sym);im=emit_program_machine(prog);obj=out/(sym+'.o');so=out/(sym+'.so');log=[];r=compile_program_machine(im,program=prog,output=obj,kind='object',linker='/missing/no-linker',command_log=log,timeout_seconds=20);req(not log and r['claims']['direct_machine_code'] and not r['claims']['assembler_used'] and obj.read_bytes()==im.object_bytes and sha(obj.read_bytes())==hobj,'exact previously observed direct object '+sym)
  compile_program_machine(im,program=prog,output=so,kind='shared',linker='ld',command_log=[],timeout_seconds=20);binary=so.read_bytes();fd,_=_sealed_executable(binary);req(os.pread(fd,len(binary)+1,0)==binary,'exact sealed native selector');lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);fn=getattr(lib,sym);fn.argtypes=[ctypes.c_uint64]*arity;fn.restype=ctypes.c_uint64;verify_loaded_symbols(fd,{sym:fn});return prog,fd,lib,fn,pin(obj.read_bytes()),pin(binary)
 pp,pfd,plib,pfn,po,ps=compile_native(runtime/'profile_mask.hepta','profile_mask',PROFILE_CORE,PROFILE_OBJECT,4);ap,afd,alib,afn,ao,ash=compile_native(abi_path/'selector_v2.hepta','select_exact',ABI_CORE,ABI_OBJECT,5)
 # Exact previous v2 compiled shared identity, independent of new loader.
 prior_abi_result=json.loads(gzip.decompress((abi_path/'actual/PUBLIC_REPORT.json.gz').read_bytes()));req(ash==prior_abi_result['v2_shared'],'exact original ABI selector shared image')
 counts={'source_native':0,'abi_native':0}
 def source_fn(*args):
  counts['source_native']+=1;return pfn(*args)
 def abi_fn(*args):
  counts['abi_native']+=1;return afn(*args)
 proj=OfflineABIProjection(runtime,source,protocol,abi,v1,am,vm,index,receipts,source_fn,abi_fn)
 old_actual=json.loads(gzip.decompress((runtime/'ACTUAL.json.gz').read_bytes()));old_projection=json.loads(gzip.decompress((runtime/'PROJECTION.json.gz').read_bytes()))
 req(old_actual['actual_profile_count']==34 and old_actual['actual_capability_tokens']==69 and old_actual['exact_native_object_sha256']==PROFILE_OBJECT and old_projection['native_object_sha256']==PROFILE_OBJECT,'exact prior source receipt')
 for r in old_actual['actual_queries']:req(source_fn(*r['inputs'])==r['actual_mask'],'actual original native source corpus')
 req(counts['source_native']==3565,'exact original source native corpus')
 for r in old_projection['results']:
  start=dict(counts);result=proj.query(*r['args']);ids=None if result is None else [p['profile'] for p in result['profiles']];req(ids==r['result_profile_ids'] and counts['source_native']-start['source_native']==r['native_calls'] and counts['abi_native']==start['abi_native'],'exact old source-only projection unchanged')
 req(counts['source_native']==3565+3626 and counts['abi_native']==0,'prior projection exact source-only native counts')
 print('PRIOR SOURCE EXACT',counts,flush=True)
 profiles={p['profile']:p for p in source['profiles']};links={r['route_id']:r for r in index['bindings']};stages={k:0 for k in ('source_native','abi_native')};results={};hashes={};selected=[]
 def run(kind,expect,row,mut=None,source_mut=None,base_candidate=None):
  b=links[row['id']];candidate=base_candidate or b['source_candidate'];profile=profiles[b['source_candidate']]
  q={'source_candidate':candidate,'family':row['family'],'operation':row['operation'],'argument_shapes':row['argument_shapes'],'result_shape':row['result_shape'],'contract_sha256':row['contract_sha256']}
  if row['family']=='stack_pressure':q.update(logical_arity=row['logical_arity'],selected_physical_indices=row['selected_physical_indices'])
  if mut is not None:mut(q)
  args={'purpose':profile['purpose'],'target':profile['target'],'scope':profile['scope'],'requires':[],'limits':{},'abi_request':q}
  if source_mut is not None:args.update(source_mut)
  before=dict(counts);r=proj.query(**args);delta={k:counts[k]-before[k] for k in counts};req(r is not None and not r['registered_or_installed'] and r['not_execution_authority'] and not r['ordinary_admission'] and r['default_selection'] is None,'projection result stays nonauthoritative')
  if expect:
   req(r['status']=='EXACT_OFFLINE_SOURCE_AND_PHYSICAL_ABI_EVIDENCE_ONLY' and r['route_id']==row['id'] and r['abi_contract']==row and r['source_candidate']==profile and r['relationship']==b and r['raw_projection']==receipts[row['id']]['raw_projection'] and r['physical_target_receipt']==receipts[row['id']]['physical_target_receipt'] and delta=={'source_native':1,'abi_native':1},'actual exact two-stage raw/physical receipt')
   selected.append({'row':row['id'],'source_candidate':candidate,'raw_projection_sha256':digest(r['raw_projection']),'physical_receipt_sha256':digest(r['physical_target_receipt']),'native_stages':delta})
  else:req(r['route_id']==0 and r['status'].startswith('REFUSED_') and 'physical_target_receipt' not in r and 'raw_projection' not in r,'mismatched route not refused '+kind)
  for k in stages:stages[k]+=delta[k]
  vals=results.setdefault(kind,{'cases':0,'success':0,'source_native':0,'abi_native':0,'statuses':{}});vals['cases']+=1;vals['success']+=int(expect);vals['source_native']+=delta['source_native'];vals['abi_native']+=delta['abi_native'];vals['statuses'][r['status']]=vals['statuses'].get(r['status'],0)+1
  hashes.setdefault(kind,hashlib.sha256()).update(canonical({'row':row['id'],'request':args,'status':r['status'],'route_id':r['route_id'],'stages':delta})+b'\n')
 rows=abi['rows']
 for r in rows:
  run('all_exact_route_receipts',True,r,source_mut={'requires':profiles[links[r['id']]['source_candidate']]['capabilities']})
  for other in rows:
   if other['id']!=r['id']:run('all_wrong_full_contract_hashes',False,r,mut=lambda q,h=other['contract_sha256']:q.update(contract_sha256=h))
  for cand in profiles:
   if cand!=links[r['id']]['source_candidate']:run('all_wrong_runtime_profile_relations',False,r,base_candidate=cand)
  for field,val in [('family','ordinary_typed'),('operation','unknown'),('argument_shapes',['unlisted_shape']),('result_shape','arbitrary_result'),('contract_sha256','invalid')]:run('explicit_abi_shape_hash_refusals',False,r,mut=lambda q,f=field,v=val:q.update({f:v}))
  for target,scope in [('x86_64-pc-windows-msvc','source_linux_ms_abi_observed'),('x86_64-unknown-linux-gnu','installed'),('aarch64-unknown-linux-gnu','physical_observed')]:run('target_scope_authority_refusals',False,r,source_mut={'target':target,'scope':scope})
  run('source_constraints_refusals',False,r,source_mut={'requires':['nonexistent_capability']})
  if r['family']=='stack_pressure':
   run('explicit_wrong_pressure_mapping',False,r,mut=lambda q:q.update(logical_arity=len(q['argument_shapes'])))
   run('explicit_wrong_pressure_mapping',False,r,mut=lambda q:q.update(selected_physical_indices=[0,1,2]))
   run('explicit_wrong_pressure_mapping',False,r,mut=lambda q:q.pop('logical_arity'))
   run('explicit_wrong_pressure_mapping',False,r,mut=lambda q:q.pop('selected_physical_indices'))
   run('explicit_wrong_pressure_mapping',False,r,mut=lambda q:q.update(argument_shapes=q['argument_shapes'][:3]))
   run('explicit_wrong_pressure_mapping',False,r,mut=lambda q:q.update(logical_arity=True))
  else:run('legacy_rejects_pressure_metadata',False,r,mut=lambda q:q.update(logical_arity=3,selected_physical_indices=[0,1,2]))
 for r in rows:
  if r['family']!='vector':continue
  h=next(x for x in rows if (x['target'],x['fixture'],x['family'])==(r['target'],r['fixture'],'hfa_input'));req(r['source_sha256']==h['source_sha256'],'original same-source distinct shape')
  run('same_source_wrong_physical_family',False,r,mut=lambda q,h=h:q.update(family=h['family'],argument_shapes=h['argument_shapes'],result_shape=h['result_shape']),base_candidate=links[h['id']]['source_candidate'])
  run('same_source_wrong_physical_family',False,h,mut=lambda q,r=r:q.update(family=r['family'],argument_shapes=r['argument_shapes'],result_shape=r['result_shape']),base_candidate=links[r['id']]['source_candidate'])
 req(len(selected)==116 and len({x['row'] for x in selected})==116 and results['all_wrong_full_contract_hashes']['abi_native']==116*115 and results['all_wrong_runtime_profile_relations']['success']==0,'complete exact bridge and wrong-contract corpus')
 # Stock VM samples for exact previously observed native source and ABI Core, no old target ABI execution.
 vm_count={'source':0,'abi':0}
 for i in (0,28,31,33):
  r=protocol['rows'][i];v=[r['meta'],r['caps_low'],r['caps_high'],r['limits']];res=execute_program(pp,'profile_mask',v);req(res['status']=='returned' and res['result']==pfn(*v),'stock VM original source query');vm_count['source']+=1
 for r in rows:
  v=[r['key'],*am.limbs(r['contract_sha256'])];ans=execute_program(ap,'select_exact',v);req(ans['status']=='returned' and ans['result']==r['id'],'stock VM exact ABI row');vm_count['abi']+=1
 # Independent negative custody controls. Synthetic invalid callback results are
 # test-only controls, never counted as actual ABI selector native execution.
 custody={};base_args=(runtime,source,protocol,abi,v1,am,vm,index,receipts,source_fn,abi_fn)
 def construct(label,index_override=None,receipt_override=None,abi_override=None):
  args=list(base_args)
  if index_override is not None:args[7]=index_override
  if receipt_override is not None:args[8]=receipt_override
  if abi_override is not None:args[3]=abi_override
  try:OfflineABIProjection(*args)
  except ValueError as exc:custody[label]=str(exc)
  else:raise ValueError('mutated immutable projection admitted '+label)
 corrupt=json.loads(canonical(index));corrupt['bindings'][0]['source_candidate']='unified_numeric_x64';construct('altered_source_relation',index_override=corrupt)
 corrupt={i:json.loads(canonical(v)) for i,v in receipts.items()};corrupt[1]['raw_projection']['generated_core_sha256']='0'*64;construct('altered_raw_projection',receipt_override=corrupt)
 corrupt={i:json.loads(canonical(v)) for i,v in receipts.items()};corrupt[1]['physical_target_receipt']['actual_typed_C_calls']+=1;construct('altered_physical_receipt',receipt_override=corrupt)
 corrupt=json.loads(canonical(abi));corrupt['rows'][0]['key']^=1;construct('altered_ABI_manifest',abi_override=corrupt)
 row=rows[0];profile=profiles[links[row['id']]['source_candidate']];q={'source_candidate':profile['profile'],'family':row['family'],'operation':row['operation'],'argument_shapes':row['argument_shapes'],'result_shape':row['result_shape'],'contract_sha256':row['contract_sha256']};call=(profile['purpose'],profile['target'],profile['scope'],[],{},q)
 rr=proj.query(*call);req(rr['route_id']==1,'actual positive receipt before copy control');rr['physical_target_receipt']['actual_typed_C_calls']=-1;rr['abi_contract']['key']=0;rr['raw_projection']['generated_core_sha256']='0'*64
 rr=proj.query(*call);req(rr['route_id']==1 and digest(rr['physical_target_receipt'])==row['target_evidence_sha256'] and digest(rr['raw_projection'])==row['raw_projection_sha256'] and rr['abi_contract']==row,'actual defensive copy independent after caller mutation');custody['actual_defensive_copy_two_native_stage_pairs']='PASS'
 for name,bad in [('synthetic_unknown_native_id',999),('synthetic_wrong_known_native_id',2),('synthetic_boolean_native_id',True)]:
  args=list(base_args);args[-1]=lambda *v,bad=bad:bad
  fake=OfflineABIProjection(*args);result=fake.query(*call);req(result['route_id']==0 and 'physical_target_receipt' not in result,'synthetic bad result must refuse');custody[name]=result['status']
 verify_loaded_symbols(pfd,{'profile_mask':pfn});verify_loaded_symbols(afd,{'select_exact':afn});req(sha(os.pread(pfd,ps['bytes']+1,0))==ps['sha256'] and sha(os.pread(afd,ash['bytes']+1,0))==ash['sha256'],'actual sealed selector bytes unchanged')
 _require_source_scope();req(not git(core,'status','--short'),'stock unchanged')
 report={'status':'DETACHED_OFFLINE_SOURCE_NATIVE_ABI_RECEIPT_PROJECTION_ACTUAL_PASS','runtime_commit':RUNTIME_COMMIT,'runtime_tree':RUNTIME_TREE,'runtime_catalogue_sha256':source['old_runtime_catalog']['sha256'],'runtime_input_pins':pins,'runtime_source_candidates':34,'runtime_candidate_artifact_records':116,'runtime_capability_tokens':69,'abi_commit':HEPTA_ABI_COMMIT,'abi_tree':HEPTA_ABI_TREE,'abi_manifest_sha256':am.MANIFEST_SHA,'bridge_index_sha256':INDEX_SHA,'exact_source_native_object':po,'actual_sealed_source_shared':ps,'exact_ABI_native_object':ao,'actual_sealed_ABI_shared':ash,'prior_native_source_corpus_replayed':3565,'prior_source_only_projection_cases_replayed':3681,'prior_source_only_projection_native_calls':3626,'bridge_cases_by_kind':results,'bridge_native_stages':stages,'bridge_transcript_hashes':{k:v.hexdigest() for k,v in hashes.items()},'exact_selected_receipt_bindings':selected,'actual_stock_VM':vm_count,'independent_immutable_custody_controls':custody,'registered_or_installed':False,'not_execution_authority':True,'ordinary_admission':False,'prior_target_ABI_executions_repeated':0,'scope':'detached offline composition of two exact original native pure selectors and immutable prior raw/physical evidence only'}
 raw=canonical(report);req(b'/workspace/' not in raw and b'/home/' not in raw,'private paths');(out/'PUBLIC_REPORT.json.gz').write_bytes(gzip.compress(raw,mtime=0));print('PASS',sum(r['cases'] for r in results.values()),stages,'VM',vm_count,'SHA',sha(raw),flush=True)
if __name__=='__main__':main()
