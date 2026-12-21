"""Synthetic terminal/schema and unchanged lifecycle-helper qualification only."""
from pathlib import Path
import ast,copy,json,os,resource,sys,time
ROOT=Path(__file__).resolve().parent
sys.dont_write_bytecode=True;sys.path.insert(0,str(ROOT))
from io_support import canonical,need,sha,write_new
from terminal_validation import *
def fixture():
 x=dict(COUNTER_LIMITS)
 x.update(schema=SCHEMA,execution_key=EXECUTION_KEY,protocol_sha256='ab'*32,passed=True,failure=None,
  own_CPU_seconds=.25,completed_child_CPU_seconds=0,own_maxrss_KiB=100,child_maxrss_KiB=0,wall_seconds=.5,
  NDU_quality_admission=False,production_admission=False,automatic_retry=False,completed_utc='2026-12-21T00:00:00+00:00',
  kernel_sha256='2f3484f01ec145cda7e24669ea41aa7721553d76e300d85c5ed9d7aec15b17dd',kernel_bytes=79880,
  native_cases_passed=189,complete_head_batches=189,native_Q49_scores=144417,argmax_outputs=48139,safe_membership_outputs=48139,
  stored_actual_inputs_only=True,new_checkpoint_created=False,fenv_scope=FENV_SCOPE,
  source_defined_machine_emissions=0,shared_links=0,linker_identity_queries=0,
  source_defined_valid_arithmetic_counts=dict(SOURCE_COUNTS),arithmetic_count_scope=ARITHMETIC_SCOPE,
  exact_real_not_floating_Actor_equivalence=True,unsafe_groups=223,unsafe_states=289,all_groups_safe=False,
  all_states_safe=False,original_negative_result_retained=True,
  group_action_output=dict(path='NATIVE_GROUP_ACTIONS.u8',bytes=48139,sha256='91212548062ec830e575eff17d0beeb5dd9924e8c3402fbd8de7849d451cb17f'),
  state_action_output=dict(path='NATIVE_STATE_ACTIONS.u8',bytes=76984,sha256='1defb8c6dbd2517814b537d72f6536e583ffc991b87b9e3dd149721c6c80312d'))
 return x
def main():
 cpu,wall=time.process_time(),time.monotonic();out=ROOT/'terminal_qualification_v1';out.mkdir(exist_ok=False)
 p_raw=(ROOT/'TERMINAL_QUALIFICATION_PROTOCOL.json').read_bytes();p=json.loads(p_raw)
 write_new(out/'CLAIM.json',canonical(dict(key=p['key'],protocol_sha256=sha(p_raw)))+b'\n')
 resource.setrlimit(resource.RLIMIT_CPU,(15,15));resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))
 for pin in p['source_pins'].values():
  b=Path(pin['path']).read_bytes();need(len(b)==pin['bytes'] and sha(b)==pin['sha256'],'frozen control source')
 # Existing process lifecycle functions are compared as AST, never invoked.
 old=ast.parse((ROOT/'reused_sources/launch_native105.py').read_bytes());new=ast.parse((ROOT/'launch_once.py').read_bytes())
 names=['save','append','proc_snapshot','sample_tree','kill_tree','rusage_dict']
 for name in names:
  a=next(n for n in old.body if isinstance(n,ast.FunctionDef) and n.name==name)
  b=next(n for n in new.body if isinstance(n,ast.FunctionDef) and n.name==name)
  need(ast.dump(a,include_attributes=False)==ast.dump(b,include_attributes=False),'unchanged lifecycle '+name)
 good=fixture();validate_worker(good);checks=[]
 positive=out/'good.json';write_new(positive,canonical(good)+b'\n');t=read_worker_terminal(positive,'ab'*32)
 need(terminal_admissible(t,0,.25,.5),'normal complete terminal');checks.append(dict(case='valid_complete',pass_=True))
 partial={k:copy.deepcopy(good[k]) for k in BASE_FIELDS}
 partial.update(passed=False,failure=dict(error='synthetic partial',traceback='synthetic only'))
 for k in COUNTER_LIMITS:partial[k]=0
 partial['target_call_intents']=partial['valid_target_calls']=1
 path=out/'partial.json';write_new(path,canonical(partial)+b'\n');v=read_worker_terminal(path,'ab'*32)
 need(v['schema_valid'] and not v['complete'] and v['worker_counters']['target_call_intents']==1
  and not terminal_admissible(v,0,1,1),'partial does not imply zero or pass')
 checks.append(dict(case='valid_partial_unreturned_native',pass_=True))
 mutations=[('passed_integer','passed',1),('negative_CPU','own_CPU_seconds',-1),('bool_CPU','own_CPU_seconds',True),
  ('nan_CPU','own_CPU_seconds',float('nan')),('inf_wall','wall_seconds',float('inf')),
  ('counter_bool','target_call_intents',True),('counter_float','target_call_intents',189.0),
  ('counter_negative','target_call_intents',-1),('counter_above_cap','target_call_intents',190),
  ('unmatched_return','target_calls_returned',188),('category_mismatch','valid_target_calls',188),
  ('original_binding_missing','original_binding_returns',0),('incomplete_state_join','state_mapping_checks',76983),
  ('new_model','model_calls',1),('new_assembly','assembly_calls',1),('new_weight','weight_edits',1),
  ('wrong_key','execution_key','other'),('malformed_SHA','protocol_sha256','x'),
  ('naive_UTC','completed_utc','2026-12-21T00:00:00'),('retry','automatic_retry',True),
  ('quality','NDU_quality_admission',True),('wrong_kernel','kernel_sha256','00'*32),
  ('kernel_bool_size','kernel_bytes',True),('unsafe_bool','unsafe_groups',True),
  ('unsafe_zero','unsafe_groups',0),('unsafe_row_wrong','unsafe_states',288),
  ('promote_group','all_groups_safe',True),('promote_state','all_states_safe',True),
  ('hide_negative','original_negative_result_retained',False),('new_checkpoint','new_checkpoint_created',True),
  ('synthetic_scope','stored_actual_inputs_only',False),('worker_child_cost','completed_child_CPU_seconds',.1),
  ('wrong_FENV_scope','fenv_scope','all environments proven')]
 bad_objects=[]
 for name,key,value in mutations:
  bad=copy.deepcopy(good);bad[key]=value;bad_objects.append((name,bad))
 bad=copy.deepcopy(good);del bad['target_calls_returned'];bad_objects.append(('missing_field',bad))
 bad=copy.deepcopy(good);bad['invented_field']=0;bad_objects.append(('extra_field',bad))
 bad=copy.deepcopy(good);bad['source_defined_valid_arithmetic_counts']['Q49_forms']=True;bad_objects.append(('source_count_bool',bad))
 bad=copy.deepcopy(good);bad['group_action_output']['sha256']='00'*32;bad_objects.append(('wrong_saved_action_identity',bad))
 for index,(name,bad) in enumerate(bad_objects):
  path=out/('bad%02d.json'%index);write_new(path,(json.dumps(bad,allow_nan=True)+'\n').encode())
  v=read_worker_terminal(path,'ab'*32)
  need(not v['schema_valid'] and not v['complete'] and v['result_parse_error']
   and v['work_accounting']=='unknown_worker_terminal' and not terminal_admissible(v,0,1,1),'rejected malformed '+name)
  checks.append(dict(case=name,pass_=True))
 for name,raw in [('top_array',b'[]'),('truncated',b'{'),('duplicate_key',b'{"schema":1,"schema":2}')]:
  path=out/(name+'.json');write_new(path,raw);v=read_worker_terminal(path,'ab'*32)
  need(not v['schema_valid'] and v['result_parse_error'] and not terminal_admissible(v,0,1,1),'bad JSON '+name)
  checks.append(dict(case=name,pass_=True))
 for name in ['absent','link']:
  path=out/(name+'.json')
  if name=='link':os.symlink(positive,path)
  v=read_worker_terminal(path,'ab'*32)
  need(not v['schema_valid'] and v['result_parse_error'],'missing/symlink unknown')
  checks.append(dict(case=name,pass_=True))
 parent_cases=[('normal_at_limits',0,30,120,True),('above_CPU',0,30.00001,1,False),
  ('above_wall',0,1,120.00001,False),('nonzero_exit',7,1,1,False),('signal',-9,1,1,False),
  ('unreaped',None,1,1,False),('unknown_CPU',0,None,1,False),('bool_CPU',0,True,1,False)]
 for name,rc,cpu_value,wall_value,expected in parent_cases:
  need(terminal_admissible(t,rc,cpu_value,wall_value)==expected,'parent gate '+name)
  checks.append(dict(case=name,pass_=True))
 poisoned=copy.deepcopy(t);poisoned['result_parse_error']='synthetic parse failure'
 need(not terminal_admissible(poisoned,0,1,1),'parse error cannot pass')
 checks.append(dict(case='parent_parse_error',pass_=True))
 need(len(checks)<=p['maximum_checks'],'frozen bounded control suite')
 result=dict(schema='wsp.n2-native-interop.terminal-control-qualification.v1',status='PASS',
  protocol_sha256=sha(p_raw),checks=checks,check_count=len(checks),unchanged_lifecycle_helper_AST=names,
  new_child_processes=0,new_native=0,new_model=0,new_dot_products=0,new_DP=0,new_candidates=0,
  process_cpu_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-wall,
  scope='synthetic terminal bytes and parent admission predicates; existing process lifecycle helpers checked as unchanged AST, not rerun')
 raw=canonical(result)+b'\n';write_new(out/'RESULT.json',raw)
 print(json.dumps(dict(status=result['status'],checks=len(checks),bytes=len(raw),sha256=sha(raw),CPU=result['process_cpu_seconds'])))
if __name__=='__main__':main()
