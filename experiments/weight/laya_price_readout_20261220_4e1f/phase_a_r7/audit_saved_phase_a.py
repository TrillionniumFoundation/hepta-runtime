"""Read-only audit of saved PhaseA receipts and output words. No model/RNG/fit."""
import argparse,collections,csv,hashlib,json,math,struct,sys
from fractions import Fraction
from pathlib import Path
PINS={
 'OWNER_RESULT.json':'c448ba9f9c08ca559e60fd0e7b3502ac6da0d92959fa4b22334f9207eac9a7b2',
 'worker/RESULT.json':'1a3137ba45cdba3637986bbac2f78e7f88a960bdee2e6cdd8ed1a753ff531f2a',
 'worker/MANIFEST.json':'a849f3fd7384e5d9880592a37f295391f0081356f77ae462e38a805d6d08926f',
 'worker/BASELINE_COMPATIBILITY.private.json':'ea22f6fd7f38a415d6a76a2b75a1f565ec7ada28389f5ff7e3aa12c82bed2ab6',
 'worker/TRAIN32_IDEAL_OUTER_BOUNDS.private.json':'79a3f9d44da0965c4a5489f3ae2bc33cf8b67d89ff31eca68158309337d667e5'}
METHODS=('direct_ridge','ridge_pgd_1','ridge_pgd_10','ridge_pgd_64','ridge_pgd_1000',
 'ce_pgd_1','ce_pgd_10','ce_pgd_64','ce_pgd_1000','permuted_ridge','norm_matched_random')
ROSTER=('original_latest_noop','canonical_latest_repack')+tuple(v+'__'+m for v in ('unprotected','protect40') for m in METHODS)
def sha(b):return hashlib.sha256(b).hexdigest()
def fraction(x):return Fraction(int(x['numerator_hex'],16),int(x['denominator_hex'],16))
def main(a):
 r=Path(a.event_root);out=Path(a.output)
 if out.exists():raise ValueError('CREATE_ONLY_OUTPUT')
 for p,h in PINS.items():
  if sha((r/p).read_bytes())!=h:raise ValueError('PIN_MISMATCH:'+p)
 delivery=json.loads(Path(a.delivery_manifest).read_text())
 expected={e['path'] for e in delivery['files']}
 if len(expected)!=143 or expected!={str(p.relative_to(r)) for p in r.rglob('*') if p.is_file()}:raise ValueError('OUTPUT_DOMAIN')
 total=0
 for e in delivery['files']:
  p=Path(e['path'])
  if p.is_absolute() or '..' in p.parts:raise ValueError('UNSAFE_MEMBER')
  b=(r/p).read_bytes();total+=len(b)
  if len(b)!=e['bytes'] or sha(b)!=e['sha256']:raise ValueError('OUTPUT_SHA:'+str(p))
 if total!=9268784:raise ValueError('OUTPUT_BYTES')
 owner=json.loads((r/'OWNER_RESULT.json').read_text());res=json.loads((r/'worker/RESULT.json').read_text())
 if owner['status']!='COMPLETE' or owner['identity_error'] is not None or res['failure'] is not None:raise ValueError('TERMINAL')
 if tuple(x['arm'] for x in res['arms'])!=ROSTER:raise ValueError('ROSTER')
 if res['counts']['new_encoder_calls'] or res['counts']['new480_output_reads'] or res['counts']['native_owner_calls']:raise ValueError('SCOPE')
 construction=json.loads((r/'worker/CONSTRUCTION_ACCOUNTING.json').read_text())
 if construction['completed_gradient_steps']!=4000 or construction['target_network_backward_calls']!=0:raise ValueError('ACCOUNTING')
 compatibility=json.loads((r/'worker/BASELINE_COMPATIBILITY.private.json').read_text())
 if not compatibility['passed'] or len(compatibility['rows'])!=72:raise ValueError('BASELINE_COMPATIBILITY')
 if not all(x['passed'] for x in compatibility['rows']):raise ValueError('BASELINE_ROW')
 base=res['arms'][0];basece=base['train32_metrics']['raw_logit_CE'];basecorrect=base['train32_metrics']['per_row_correct']
 basew=(r/'worker/arms/original_latest_noop/stored_effective_row.f32le').read_bytes()
 basev=struct.unpack('<768f',basew);rows=[];groups=collections.defaultdict(list)
 for x in res['arms']:
  name=x['arm'];q=r/'worker/arms'/name
  if json.loads((q/'RESULT.json').read_text())!=x:raise ValueError('ARM_RESULT_MIRROR')
  if x['status']!='STORED_AND_REPLAYED' or not x['within_original_three_layer_budget']:raise ValueError('ARM_REPLAY_BUDGET')
  if sha((q/'adapter.safetensors').read_bytes())!=x['artifact']['sha256']:raise ValueError('ARM_ARTIFACT')
  groups[x['artifact']['sha256']].append(name)
  guards=x['original40_protection']
  if len(guards)!=40:raise ValueError('PROTECTION_DOMAIN')
  fails={'PRICE_residual':0,'ACT_residual':0,'PRICE_argmax':0,'finite_point_margin_certificate':0,'ACT_research_signal':0}
  for g in guards:
   flags=(g['price']['within_declared_residual'],g['ACT']['within_declared_residual'],
    g['same_noop_PRICE_answer'],g['price_decision']['finite_point_stability_certified'],
    g['original_v2_research_recommendation_equal'])
   if all(flags)!=g['protected_pass']:raise ValueError('GUARD_CONJUNCTION')
   for k,v in zip(fails,flags):fails[k]+=int(not v)
  if all(g['protected_pass'] for g in guards)!=x['protection_pass']:raise ValueError('ARM_PROTECTION')
  w=(q/'stored_effective_row.f32le').read_bytes();v=struct.unpack('<768f',w)
  train=x['train32_metrics']
  if train['correct']!=sum(train['per_row_correct']) or train['rows']!=32:raise ValueError('TRAIN_COUNTS')
  row={'arm':name,'status':x['status'],'artifact_sha256':x['artifact']['sha256'],
    'correct_of_32':train['correct'],'accuracy':train['accuracy'],'CE':train['raw_logit_CE'],'CE_minus_noop':train['raw_logit_CE']-basece,
    'Brier':train['Brier'],'same_train32_correctness_vector_as_noop':train['per_row_correct']==basecorrect,
    'protection_required':x['protection_required'],'protection_pass':x['protection_pass'],
    'failed_protected_rows':sum(not g['protected_pass'] for g in guards),
    **{'fail_'+k:n for k,n in fails.items()},
    'PRICE_protect40_max_abs_drift':max(g['price']['max_absolute_drift'] for g in guards),
    'ACT_protect40_max_abs_drift':max(g['ACT']['max_absolute_drift'] for g in guards),
    'ACT_protect40_rows_with_word_changes':sum(not g['ACT']['exact_F32_word_equality'] for g in guards),
    'scorer3_parent_relative_l2':x['original_norm_report']['layers']['scorer.3']['relative_l2'],
    'global_parent_relative_l2':x['original_norm_report']['global_relative_l2'],
    'full_three_layer_budget_pass':x['within_original_three_layer_budget'],
    'protection_numeric_rank':x.get('protection_numeric_rank'),'protection_svd_cutoff':x.get('protection_svd_cutoff'),
    'effective_row_words_changed_vs_latest':sum(w[i:i+4]!=basew[i:i+4] for i in range(0,len(w),4)),
    'effective_row_l2_distance_vs_latest':math.sqrt(sum((p-q)**2 for p,q in zip(v,basev))),
    'merged_vs_unmerged_word_equal':x['merged_unmerged_PRICE_comparison']['all_word_equal'],
    'merged_vs_unmerged_max_abs_drift':x['merged_unmerged_PRICE_comparison']['max_absolute_drift'],
    'random_norm_match_pass':x.get('stored_parent_norm_match_pass')}
  rows.append(row)
 bounds=json.loads((r/'worker/TRAIN32_IDEAL_OUTER_BOUNDS.private.json').read_text())
 if len(bounds)!=32:raise ValueError('BOUND_DOMAIN')
 witness=[];paircount=0
 for item in bounds:
  flags=[]
  for p in item['pairs']:
   u=fraction(p['upper']);bad=u<0;tie=(u==0 and p['competitor']<item['target'])
   if bad!=p['strictly_unreachable_pair'] or tie!=p['target_tie_loses_to_lower_index']:raise ValueError('EXACT_BOUND_FLAGS')
   flags.append(bad or tie);paircount+=bad
  if any(flags)!=item['ideal_classification_impossible']:raise ValueError('ROW_BOUND_FLAG')
  if any(flags):witness.append(min(fraction(p['upper']) for p in item['pairs']))
 tracks=construction['pgd_attempt_details'];sigmas={}
 for t in tracks:
  if t['objective']=='ce':
   L=1./t['fixed_step'];sigmas[t['variant']]=math.sqrt(max(0.,64*(L-.001)))
 budget=json.loads((r/'worker/EXACT_IDEAL_BUDGET.private.json').read_text())
 radius=math.sqrt(float(fraction(budget['nominal_radius_squared'])))
 data={'schema':'wsp.price.phaseA.saved-results-audit.v1','status':'PASS_SAVED_ARTIFACT_AUDIT',
  'original_output_files':143,'original_output_bytes':total,'original_output_pins':PINS,
  'new_model_calls':0,'new_fit_calls':0,'new_encoder_calls':0,'new_RNG_calls':0,
  'scope':'Posthoc read-only audit. No candidate or data selection and no fresh generalization evidence.',
  'owner_cost':{k:owner[k] for k in ('combined_CPU_until_receipt_sample','wall_until_receipt_sample_including_terminal_hash_closure','worker_peak_RSS_bytes_observed','timing_excludes_final_receipt_write_and_process_exit')},
  'worker_counts':res['counts'],'construction_accounting':construction,'compatibility_passed_rows':72,
  'all_24_train32_correct':all(x['correct_of_32']==1 for x in rows),
  'all_24_same_train_correctness_vector':all(x['same_train32_correctness_vector_as_noop'] for x in rows),
  'all_24_effective_budget_pass':all(x['full_three_layer_budget_pass'] for x in rows),
  'ideal_bound':{'evaluated_rows':32,'excluded_rows':len(witness),'optimistic_accuracy_upper':(32-len(witness))/32,
   'strictly_unreachable_pairs':paircount,'minimum_strong_witness_slack':float(-max(witness)),
   'classification_flags_rechecked_with_Fraction':True,'margins_and_sqrt_not_recomputed':True,
   'scope':'Existing exact-real nominal shared-readout ball only; neither upstream edits nor every arbitrary F32 two-linear factorization are bounded.'},
  'geometry':{'shared_effective_row_shape':[1,768],'rank_one_output_is_not_extra_rank_restriction':True,
   'numeric_protection_constraint_shape':[280,768],'numeric_rank':280,'remaining_numeric_dimensions':488,
   'CE_sigma_inferred_from_saved_Lipschitz_steps':sigmas,
   'protected_to_unprotected_sigma_ratio':sigmas['protect40']/sigmas['unprotected'],
   'nominal_radius':radius,'approx_protected_centered_logit_diameter_bound':2*radius*sigmas['protect40'],
   'inference_scope':'Approximate algebra from stored reciprocal steps, not a new SVD, exact nullspace proof or uniform F32 rounding certificate.'},
  'duplicate_actual_artifact_groups':[v for v in groups.values() if len(v)>1],
  'distinct_actual_artifacts':len(groups),'arms':rows}
 if any(k=='torch' or k.startswith('torch.') or k=='numpy' or k.startswith('numpy.') for k in sys.modules):raise ValueError('UNEXPECTED_FRAMEWORK')
 out.mkdir(parents=True)
 with (out/'AUDIT_SUMMARY.json').open('x') as f:json.dump(data,f,indent=2,sort_keys=True,allow_nan=False);f.write('\n')
 with (out/'ARM_TABLE.csv').open('x',newline='') as f:
  w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
 print(json.dumps({k:data[k] for k in ('status','all_24_train32_correct','all_24_same_train_correctness_vector','distinct_actual_artifacts','ideal_bound','geometry')}))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--event-root',required=True);p.add_argument('--delivery-manifest',required=True);p.add_argument('--output',required=True);main(p.parse_args())
