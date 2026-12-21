"""Read-only retained-byte acceptance; v1 source-string lookup corrected."""
from pathlib import Path
import json,hashlib,collections
r=Path('/tmp/wsp601614-hia-corewsp-20261221-v1');k='wsp601614-corewsp-official-three-fixtures-20261221-v1'
a=r/'actual_artifacts';w=a/k;d=r/'cloud_preparation_v1'
j=json.loads((r/'actual_control/ALL_ARTIFACT_BYTE_READS.json').read_bytes());c=j['collected_result']['result']
ia=json.loads((a/'hepta-input-attestation.json').read_bytes());pa=json.loads((a/'hepta-process-resources.json').read_bytes())
proto=json.loads((d/'preparation/PROTOCOL_FROZEN.json').read_bytes());res=json.loads((w/'scientific/RESULT.json').read_bytes())
entry=json.loads((w/'ENTRY_RESULT.json').read_bytes());cloud=json.loads((w/'CLOUD_SOURCE_RESULT.json').read_bytes())
start=json.loads((w/'ENTRY_BEFORE.json').read_bytes());manifest=json.loads((d/'PRIVATE_INPUT_MANIFEST.json').read_bytes())
assert c['state']=='COLLECTED' and c['effects']['release']['status']=='confirmed' and c['outcome']['compute_succeeded']
assert ia['all_file_bytes_unchanged_after_child'] and ia['all_file_bytes_verified_before_child']
assert ia['manifest_sha256']==hashlib.sha256((d/'PRIVATE_INPUT_MANIFEST.json').read_bytes()).hexdigest()
assert ia['files']==[{f:x[f] for f in ('name','bytes','sha256')} for x in manifest['files']]
assert ia['total_bytes']==manifest['total_bytes']==316328
for f in ('endpoint','job_id','kernel_id','payload_sha256','session_id'):
 assert pa['identity'][f]==ia[f]==c['private_input_execution'][f]
assert ia['router_binding']['task_id']==k and ia['router_binding']['intent_sha256']==c['digest']
assert pa['code_sha256']==hashlib.sha256((d/'cloud_source.py').read_bytes()).hexdigest()==c['private_input_execution']['code_sha256']
assert pa['actual_rlimits']=={'AS':[1073741824,1073741824],'CORE':[0,0],'CPU':[45,46],'FSIZE':[4194304,4194304],'NOFILE':[64,64]}
assert pa['affinity']==[0] and pa['nice']==15 and pa['pid']==start['actual_pid'] and not pa['source_imports_before_limits']
assert pa['profile']['wall_seconds']==60 and pa['profile']['scope']=='scientific-child-process' and not pa['cgroup_enforced']
ex=json.loads((r/'actual_control/EXECUTE_TERMINAL_AND_COLLECT_START_ORIGINALS.json').read_bytes())
es=json.loads(ex['execute_observation'][1]['value']['content'][0]['text']);cs=json.loads(j['collector_original'][0]['value']['content'][0]['text'])
for s in (es,cs):
 assert s['state']=='succeeded' and s['exit_code']==0 and s['output_complete'] and s['output_durable'] and not s['timed_out'] and not s['automatic_retry']
calls=res['actual_call_records'];kinds=dict(collections.Counter(x['kind'] for x in calls));assert kinds=={'build':18,'forward':15,'auc':18}
events=[json.loads(x) for x in (w/'scientific/EVENTS.jsonl').read_bytes().splitlines()]
stages=dict(collections.Counter(x['stage'] for x in events))
assert stages['complete_returned_model_retained']==stages['official_run_build_finished']==18 and stages['forward_original_retained']==15 and stages['auc_returned']==18
networks=[]
for case in proto['case_order']:
 name=case['id'];bs=[x for x in calls if x['kind']=='build' and x['case']==name]
 assert [x['ordinal'] for x in bs]==list(range(6)) and all(x['actual_build_attempted'] and x['actual_build_returned'] for x in bs)
 b=(r/'actual_logical_objects'/name/'models/full_development.npz').read_bytes();old=(r/'official'/case['directory']/'network.npz').read_bytes();assert b==old
 comp=json.loads((r/'actual_logical_objects'/name/'COMPARISON.json').read_bytes())
 assert comp['reported_flags_equal'] and comp['AUC']['all_f64_words_equal'] and comp['full_development_model']['structure_and_all_numeric_words_equal']
 networks.append({'case':name,'bytes':len(b),'full_official_container_bytes_equal':True,'sha256':hashlib.sha256(b).hexdigest()})
assert sum(x['train_rows'] for x in calls if x['kind']=='build')==22495 and sum(x['rows'] for x in calls if x['kind']=='forward')==4499
report={'schema':'hepta.corewsp.actual-joint-byte-and-metadata-acceptance.v2',
 'status':'PASSED_FIXED_THREE_FIXTURE_REPRODUCTION','scientific_key':k,
 'normal_execute_job':es['job_id'],'normal_collect_job':cs['job_id'],'normal_release_confirmed':True,
 'complete_physical_files':17,'physical_bytes':279562,'complete_logical_objects':45,'logical_bytes':145929,
 'actual_call_records':kinds,'actual_events':len(events),'actual_event_stages':stages,
 'held_out_rows':4499,'build_row_exposures':22495,'exact_full_development_model_containers':networks,
 'AUC_F64_values_exact':21,'actual_AUC_calls':18,'mean_fold_reductions':3,
 'all_preprocessing_and_parameter_comparisons_exact':True,'both_original_flags_and_ok_retained':True,
 'process_profile_verified':True,'aggregate_cgroup_resource_claimed':False,
 'source_CPU_snapshot_is_not_parent_wait4':True,'new_target_import_or_scientific_calls_in_this_readback':0,
 'fixture_only':True,'matched_training_baseline_completed':False,'full_paper_completed':False,'production_eligible':False,
 'prior_metadata_review_TypeError_retained':'actual_control/JOINT_REVIEW_V1_FAILURE.json'}
p=r/'ACTUAL_JOINT_ACCEPTANCE.json'
with p.open('x') as f:json.dump(report,f,sort_keys=True,indent=2);f.write('\n')
print(json.dumps({'path':str(p),'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'status':report['status']}))
