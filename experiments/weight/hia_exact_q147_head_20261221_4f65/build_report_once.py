"""Summarize saved receipts only; never import a head, model, or native worker."""
from pathlib import Path
from collections import Counter
import hashlib,json,os,sys,time
ROOT=Path('/workspace/scratch/4f65de059a71')
AUTHOR=ROOT/'native_exact_q147_head_preparation'
HERE=Path(__file__).resolve().parent
def read(p):return json.loads(p.read_bytes())
def pin(p):
 b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def write(p,b):
 with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def main():
 start=time.process_time();rp=Path(sys.argv[1]).resolve();review=read(rp)
 parent=read(AUTHOR/'native_execution_v1/LAUNCH_RESULT.json');w=read(AUTHOR/'native_execution_v1/worker/RESULT.json')
 if parent['passed'] is not True or w['passed'] is not True:raise ValueError('saved terminal not passed')
 if not str(review.get('review_status','')).startswith('PASS'):raise ValueError('independent posterior required')
 cases=[read(AUTHOR/'native_execution_v1/worker'/('case%03d.json'%i)) for i in range(105)]
 if not all(c['index']==i and c['passed'] is True for i,c in enumerate(cases)):raise ValueError('case extent')
 v=[c for c in cases if c['kind']=='valid']
 s={
  'schema':'wsp.exact-q147-head.native105.scalar-summary.v1',
  'status':'NATIVE_FUNCTIONAL_PASS_WITH_INDEPENDENT_SAVED_OUTPUT_REVIEW',
  'protocol':pin(AUTHOR/'PROTOCOL_FROZEN.json'),'request':pin(AUTHOR/'REQUEST_FROZEN.json'),
  'generated_HIA':pin(AUTHOR/'source/exact_f32_q147_f64_h49_safe_argmax.hepta'),
  'independent_preexecution_review':pin(AUTHOR/'INDEPENDENT_REVIEW.json'),
  'independent_postexecution_review':pin(rp),
  'parent':pin(AUTHOR/'native_execution_v1/LAUNCH_RESULT.json'),
  'worker':pin(AUTHOR/'native_execution_v1/worker/RESULT.json'),
  'ELF':{'bytes':w['kernel_bytes'],'sha256':w['kernel_sha256']},
  'native_entries':w['target_call_intents'],'native_returns':w['target_calls_returned'],
  'valid_batches':len(v),'valid_rows':sum(c['head_summary']['rows'] for c in v),'refused_cases':len(cases)-len(v),
  'status_histogram':dict(sorted(Counter(str(c['return_word']) for c in cases).items())),
  'synthetic_unsafe_rows':sum(c['head_summary']['unsafe_rows'] for c in v),
  'synthetic_all_safe_batches':sum(c['head_summary']['all_safe'] for c in v),
  'score_count':w['native_Q49_scores'],'action_and_membership_count':w['argmax_outputs'],
  'FENV_reads':w['fegetenv_calls_returned'],'FENV_restores':w['fesetenv_calls_returned'],
  'saved_full_FENV_snapshots_equal_in_this_run':all(c['fenv_before_hex']==c['fenv_after_hex']==c['fenv_restored_hex'] for c in cases),
  'full_FENV_equality_is_universal_proof':False,
  'source_defined_completed_valid_arithmetic':w['source_defined_valid_arithmetic_counts'],
  'source_defined_counts_are_hardware_counts':False,
  'native_cost':{
   'wait4_child_CPU_seconds':parent['wait4_usage']['CPU_seconds'],
   'parent_CPU_seconds':parent['launcher_own_usage']['CPU_seconds'],
   'sum_nonoverlapping_observed_CPU_seconds':parent['wait4_usage']['CPU_seconds']+parent['launcher_own_usage']['CPU_seconds'],
   'worker_self_CPU_already_in_wait4':w['own_CPU_seconds'],
   'worker_reaped_linker_CPU_already_in_wait4':w['completed_child_CPU_seconds'],
   'fork_to_reaped_wall_seconds':parent['child_group_wall_seconds'],
   'launcher_total_wall_seconds':parent['launcher_total_wall_seconds']},
  'actual_checkpoint_or_parameter_vectors_used':0,'model_Actor_DP_solver_training_calls':0,
  'new_weight_candidates':0,'exact_head_is_NumPy_Actor_equivalence':False,
  'NDU_quality_owner_production_admission':False,'N2_actual_interop_executed':False,
  'source_state_at_freeze_preserved_as_historical':True,
  'reporting_CPU_seconds_excludes_science':time.process_time()-start}
 write(HERE/'SCALAR_SUMMARY.json',(json.dumps(s,ensure_ascii=False,indent=2,sort_keys=True)+'\n').encode())
 t=(HERE/'REPORT_TEMPLATE_ZH.md').read_text()
 for k,z in {'@POSTERIOR_FILE@':str(rp.relative_to(ROOT)),'@POSTERIOR_SHA@':pin(rp)['sha256'],
  '@STATUSES@':json.dumps(s['status_histogram'],sort_keys=True),'@UNSAFE_ROWS@':str(s['synthetic_unsafe_rows']),
  '@ALL_SAFE_BATCHES@':str(s['synthetic_all_safe_batches']),'@FENV_EQUAL@':str(s['saved_full_FENV_snapshots_equal_in_this_run'])}.items():t=t.replace(k,z)
 if '@POSTERIOR_' in t:raise ValueError('unfinished reference')
 report=HERE/'Hepta_HIA_Exact_Q147_H49_Native_Qualification_20261221_4f65_ZH.md';write(report,t.encode())
 print(json.dumps({'report':pin(report),'scalar':pin(HERE/'SCALAR_SUMMARY.json'),'reporting_CPU_seconds':time.process_time()-start},sort_keys=True))
if __name__=='__main__':main()
