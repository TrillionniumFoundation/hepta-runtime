from common import *
from mathematics import *
from stages import load_current_case
from actor_and_guard import load_original_guard,original_guard

class OriginalInputs:
 def __init__(self,assets):self.assets=assets
 def obj(self,name):
  raw=self.assets.input('cases' if name=='CASES_FROZEN.json' else name)
  return json.loads(gzip.decompress(raw) if name.endswith('.gz') else raw)
def support_for(assets,ledger):
 module=load_module('q147_original_support_contract',assets.root/'original_support/support_contract.py')
 return module.Support(OriginalInputs(assets),ledger.counts)
def read_models(assets,run):return {a:obj(run/('baselines' if a in BASELINES else 'candidates')/a/'MODEL.json.gz') for a in ARMS}
def check_candidate_freeze(run):
 frozen=obj(run/'CANDIDATES_FROZEN.json');need(frozen['all_10_new_candidates_frozen'] is True,'all candidate freeze before validation')
 for p in frozen['files']:checked(run/p['relative_path'],p)
 checked(run/'FIT_COSTS.json',frozen['fit_costs'])
 return frozen
def case_evaluate(np,assets,rt,support,models,rec,run,ledger,create):
 d=load_current_case(np,assets,rt,rec,run,ledger,create);world,laws,H,parentforward,teach=(d[k] for k in ['world','laws','H','forward','teacher'])
 folder=run/'evaluations'/rec['case_id'];orig_rec=next(x for x in support.cases if x['case_id']==rec['case_id'])
 outputs={};actions={};values={};pathvalues={};structural={};summaries={}
 for arm in ARMS:
  with ledger.block('original_full_shape_head',case_id=rec['case_id'],arm=arm):forward,act=rt.head(models[arm],H,parentforward,world['masks'])
  if arm=='parent':need(forward.tobytes()==parentforward.tobytes(),'shared parent head equals actual full Actor')
  need(all(a in (1,2,3) or a==teach['terminal'][i] for i,a in enumerate(act)),'every realizable policy in fixed-terminal restricted support')
  actions[arm]=act
  qp=write(folder/(arm+'_Q3.f64le'),forward[:,1:4].copy().tobytes())
  outputs[arm]={'Q3':qp,'full_forward50_sha256':pin(forward.tobytes())['sha256'],'shape':[rec['states'],50],'lossless_fixed47_source':str(run/'current_cases'/rec['case_id']/'PARENT_FORWARD50.f64le')}
  write(folder/(arm+'_ACTIONS.u8'),bytes(act))
  structural[arm]=support.structural(orig_rec,act);values[arm]={};pathvalues[arm]={}
  for lawname,law in laws.items():
   with ledger.block('original_exact_DP_and_independent_check',case_id=rec['case_id'],arm=arm,law=lawname):
    v=rt.value(law,act);ind=independent_values(world['raw_laws'][lawname],world['masks'],act)
    need(v==ind,'independent recursive original raw-law value equality');ledger.counts['independent_recursive_policy_rows']+=len(v)
    need(all(x>=y for x,y in zip(teach['laws'][lawname]['restricted']['v'],v)),'restricted oracle all-state upper bound')
    pv=paths(law,act,v,ledger.counts)
   values[arm][lawname]=v;pathvalues[arm][lawname]=pv
 pathrows=support.paths(orig_rec,laws,{'reference_r3':actions['reference_r3'],'native_final':actions['parent'],'adam_final':actions['e6']})
 for arm in ARMS:
  pathfail=[{'law':r['law'],'state':r['state'],'required_action':r['action'],'actual_action':actions[arm][r['state']]} for r in pathrows if actions[arm][r['state']]!=r['action']]
  structural[arm]['required_path_failures']=pathfail;paired={}
  for lawname in LAWS:
   paired[lawname]={}
   for baseline in BASELINES:
    dv=[a-b for a,b in zip(values[arm][lawname],values[baseline][lawname])]
    dn=[a-b for a,b in zip(pathvalues[arm][lawname]['calls'],pathvalues[baseline][lawname]['calls'])]
    row=fstats(dv)
    row.update({'root_delta_exact':str(dv[0]),'negative_state_indices':[i for i,x in enumerate(dv) if x<0],'root_call_difference_exact':str(dn[0]),'common_per_call_net_form':'deltaV - c*(N_candidate-N_baseline)','break_even_if_more_calls_exact':str(dv[0]/dn[0]) if dn[0]>0 else None})
    paired[lawname][baseline]=row
  summaries[arm]={'paired':paired,'root_values':{l:str(values[arm][l][0]) for l in LAWS},'root_calls':{l:str(pathvalues[arm][l]['calls'][0]) for l in LAWS},'action_changes_from_parent':sum(x!=y for x,y in zip(actions[arm],actions['parent'])),'structural':structural[arm],'forward':outputs[arm]}
 gaps={l:{'terminal_loss':fstats([x-y for x,y in zip(teach['laws'][l]['full']['v'],teach['laws'][l]['restricted']['v'])]),'parent_head_space':fstats([x-y for x,y in zip(teach['laws'][l]['restricted']['v'],values['parent'][l])]),'root_terminal_loss_exact':str(teach['laws'][l]['full']['v'][0]-teach['laws'][l]['restricted']['v'][0]),'root_parent_head_space_exact':str(teach['laws'][l]['restricted']['v'][0]-values['parent'][l][0])} for l in LAWS}
 conflict=[i for i in range(rec['states']) if not set(teach['laws'][LAWS[0]]['restricted']['ties'][i]).intersection(teach['laws'][LAWS[1]]['restricted']['ties'][i])]
 save_gz(folder/'VALUES_PATHS_EXACT.json.gz',fraction_text({'values':values,'paths':pathvalues,'actions':actions}))
 result={'case_id':rec['case_id'],'role':rec['role'],'source_group':rec['source_group'],'states':rec['states'],'arms':summaries,'oracle_gaps':gaps,'two_law_restricted_optimal_action_conflict_states':conflict,'nonempty_intersection_does_not_prove_Q147_realizability':True,'fresh_holdout_claimed':False}
 save(folder/'CASE_SUMMARY.json',result);return result

def select_candidate(validation,guards,fit_reports):
 need(len(validation)==16 and all(r['role']=='validation' for r in validation),'validation-only exact selection')
 outcomes={};winner='parent';best=(F(0),F(0),F(0))
 for arm in sorted(FITS):
  reasons=[];guard=guards[arm]
  if not guard['passed']:reasons.append('original46686_failure')
  if not guard['outer_box_passed']:reasons.append('original_Fraction_outer_box_failure')
  if any(row['arms'][arm]['paired'][law]['parent']['negative'] for row in validation for law in LAWS):reasons.append('validation_any_state_value_regression')
  if any(not row['arms'][arm]['structural']['all_original_structural_predicates'] or row['arms'][arm]['structural']['required_path_failures'] for row in validation):reasons.append('validation_actual_original_structural_or_path_failure')
  means={law:sum((F(row['arms'][arm]['paired'][law]['parent']['root_delta_exact']) for row in validation),F(0))/16 for law in LAWS}
  norm=F(fit_reports[arm]['actual_delta_L2_squared_exact']);score=(min(means.values()),sum(means.values(),F(0))/2,-norm)
  outcomes[arm]={'eligible':not reasons,'reasons':reasons,'law_mean_root_deltas':{k:str(v) for k,v in means.items()},'score_exact':list(map(str,score)),'cross_target_J_used':False}
  if not reasons and score>best:winner=arm;best=score
 return {'selected':winner,'comparison_order':'min_l(mean_w deltaV_l), mean_l(mean_w deltaV_l), negative actual patch norm squared, ascending arm name','main_fits_only':True,'outcomes':outcomes,'parent_fallback_uses_original_bytes_and_preserves_old_failures':True,'train_values_used_for_selection':False,'audit_values_used_for_selection':False}

def validation(np,assets,rt,run,ledger):
 frozen=check_candidate_freeze(run);models=read_models(assets,run);support=support_for(assets,ledger);guards={}
 with ledger.block('original_shared_guard_decode',shared=True):compiled,checker,shared=load_original_guard(np,assets,ledger)
 for arm in ARMS:
  with ledger.block('original46686_and_legacy_box',arm=arm):guards[arm]=original_guard(np,compiled,checker,shared,models[arm],ledger)
 save(run/'ORIGINAL_GUARDS_ALL_ARMS.json',guards);rows=[]
 for role in ['fit','validation']:
  for rec in assets.cases_for(role):rows.append(case_evaluate(np,assets,rt,support,models,rec,run,ledger,role=='validation'))
 resultpin=save(run/'DEVELOPMENT_CASE_SUMMARIES.json',rows)
 selected=select_candidate([r for r in rows if r['role']=='validation'],guards,frozen['reports'])
 selected.update({'schema':'hepta.q147.restricted2x2.selection.v1','candidate_freeze':file_pin(run/'CANDIDATES_FROZEN.json'),'development_summaries':resultpin,'guards':file_pin(run/'ORIGINAL_GUARDS_ALL_ARMS.json'),'historical_guard_includes_17_audit_worlds':True,'new_audit_actor_head_DP_calls':0})
 costpin=save(run/'VALIDATION_COSTS.json',ledger.snapshot())
 selected['validation_costs']=costpin
 selected['development_files']=[{'relative_path':str(p.relative_to(run)),**pin(p.read_bytes())} for name in ['current_cases','evaluations'] for p in sorted((run/name).rglob('*')) if p.is_file()]
 save(run/'SELECTION_FROZEN.json',selected)

def audit(np,assets,rt,run,ledger):
 check_candidate_freeze(run);selection=obj(run/'SELECTION_FROZEN.json')
 checked(run/'CANDIDATES_FROZEN.json',selection['candidate_freeze'])
 checked(run/'VALIDATION_COSTS.json',selection['validation_costs'])
 for p in selection['development_files']:checked(run/p['relative_path'],p)
 checked(run/'DEVELOPMENT_CASE_SUMMARIES.json',selection['development_summaries']);checked(run/'ORIGINAL_GUARDS_ALL_ARMS.json',selection['guards'])
 models=read_models(assets,run);support=support_for(assets,ledger);rows=[]
 for rec in assets.cases_for('exposed_audit'):rows.append(case_evaluate(np,assets,rt,support,models,rec,run,ledger,True))
 save(run/'EXPOSED_AUDIT_CASE_SUMMARIES.json',rows);save(run/'AUDIT_COSTS.json',ledger.snapshot())
 save(run/'AUDIT_FROZEN.json',{'schema':'hepta.q147.restricted2x2.audit.v1','selection':file_pin(run/'SELECTION_FROZEN.json'),'summary':file_pin(run/'EXPOSED_AUDIT_CASE_SUMMARIES.json'),'all145_previously_exposed':True,'selected_arm_unchanged':selection['selected'],'no_post_audit_reselection':True,'audit_cases':len(rows),'files':[{'relative_path':str(p.relative_to(run)),**pin(p.read_bytes())} for name in ['current_cases','evaluations'] for p in sorted((run/name).rglob('*')) if p.is_file()]})
