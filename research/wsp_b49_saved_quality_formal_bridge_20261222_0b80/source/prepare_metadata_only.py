"""Package fixed metadata/source and hash three saved bodies; never inspect Q/H arrays."""
from pathlib import Path
import ast,hashlib,json,shutil

R=Path(__file__).resolve().parent;W=R.parent
OLD=W/'f64_read49_x230_bridge_preparation_v1'
BASE=W/'belief49_shared_head_feasibility_v1'
GOOD=W/'belief49_shared_head_exact_active_repair_v1'
REMOTE='/home/qian/HeptaWspRead49F64Bridge0b80V1/b49_saved_quality_bridge_v1'
def pin(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def obj(p):return json.loads(p.read_text())
def enc(d):return (json.dumps(d,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
def write(path,b):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as f:f.write(b)
oldp=obj(OLD/'PROTOCOL_FROZEN.json')
baseout=BASE/'real_execution_v1/downloaded_output'
base=obj(baseout/'RESULT.json');prep=base['phases']['prepare']
parent_path=R/'body_materialized/PARENT_BODY196.f64le'
parent=parent_path.read_bytes();assert pin(parent)=={k:prep['files']['parent'][k] for k in ('bytes','sha256')}
header={'__metadata__':{'research_contract':'B49 saved-output quality integration v1',
 'source_parent_body196_sha256':pin(parent)['sha256'],
 'parameter_layout':'W2 192 F64 words then b2 four F64 words',
 'current_candidate_identity':'external immutable protocol and receipts only'},
 'network.w2':{'dtype':'F64','shape':[4,48],'data_offsets':[0,1536]},
 'network.b2':{'dtype':'F64','shape':[4],'data_offsets':[1536,1568]}}
h=json.dumps(header,sort_keys=True,separators=(',',':')).encode();h+=b' '*((-len(h))%8)
header_prefix=len(h).to_bytes(8,'little')+h
write(R/'IMMUTABLE_HEADER.bin',header_prefix)
sourcepins=[]
for p in sorted((R/'source').glob('*.py')):
    raw=p.read_bytes();ast.parse(raw);sourcepins.append({'path':p.name,**pin(raw)})
assert len(sourcepins)==7
qualroot=REMOTE+'/slot_fault_qualification'
qualsources={name:pin(path.read_bytes()) for name,path in {
    'qualify_slot_once.py':R/'qualify_slot_once.py',
    'common.py':R/'source/common.py','slot_state.py':R/'source/slot_state.py'}.items()}
qprotocol={
 'schema':'hepta.b49-slot-post-rename-qualification.v1',
 'status':'DRAFT_SOURCE_REVIEW_ONLY','execution_authorized':False,
 'event_key':'wsp0b80-b49-slot-post-rename-qualification-once-v1',
 'root':qualroot,'host':'x230','sources':qualsources,
 'fixture':{'count':1,'parent_and_candidate':'fixed tiny ASCII byte fixtures only',
    'injection':'exactly once after HEAD os.replace and before the following directory fsync',
    'stale_controller_generation':0,'required_disk_generation_after_fault':1,
    'required_restored_generation':2,'full_parent_equality_required':True},
 'resource_contract':{'CPU_soft_hard_seconds':[2,3],'AS_bytes':128*1024*1024,
    'H_memory_max_bytes':256*1024*1024,'H_timeout_seconds':8,'H_cpu_quota_percent':100,
    'nice':15,'one_affinity_cpu':True,'python_alarm_seconds':5,
    'NOFILE':32,'FSIZE_bytes':65536,'protocol_read_cap':16384,'each_source_read_cap':65536,
    'output_writer_precharge_bytes':32768,'separate_once_claim_bytes':65,
    'terminal_stdout_required_complete':True,'postflush_CPU_acceptance_seconds':2,
    'postflush_wall_acceptance_seconds':5},
 'scope':{'native_calls':0,'MCP_calls':0,'model_calls':0,'scientific_arrays_opened':0,
    'single_writer_isolated_slot':True,'catchable_exception_only':True,
    'arbitrary_crash_power_loss_or_concurrent_writers_guaranteed':False},
 'acceptance':{'passed_fixture_and_durable_exit0_and_complete_logs':True,
    'same_common_and_slot_source_pins_as_actual_transactions':True,
    'unknown_requires_same_identity_readonly_recovery':True,'no_automatic_retry':True}}
qd=R/'slot_fault_qualification';qd.mkdir()
write(qd/'PROTOCOL_DRAFT.json',enc(qprotocol))
write(qd/'H_REQUEST_DRAFT.json',enc({'host':'x230','executable':'/usr/bin/python3',
    'args':['-I','-B',qualroot+'/qualify_slot_once.py','FINAL_PROTOCOL_SHA_PENDING_REVIEW'],
    'cwd':qualroot,'idempotency_key':qprotocol['event_key'],'timeout_seconds':8,
    'memory_max_bytes':256*1024*1024,'cpu_quota_percent':100,'nice':15}))
cases=[];metadata_read=0;body_byte_reads=len(parent)
for label,scientific_root,phase in [('original_qp',BASE,'solve'),('exact_repair',GOOD,'repair')]:
    output=scientific_root/'real_execution_v1/downloaded_output';top=obj(output/'RESULT.json')
    event_root=scientific_root/'real_execution_v1';dest=R/'cases'/label;dest.mkdir(parents=True)
    evidence={};inputs=[];stage=[]
    def add(name,local,expected=None,remote_origin=None):
        local=Path(local)
        # Scientific arrays are not decoded or read by metadata preparation.
        if expected is None:
            data=local.read_bytes();identity=pin(data)
            write(dest/'metadata'/name,data)
        else:identity={k:expected[k] for k in ('bytes','sha256')}
        item={'path':'inputs/'+name,**identity};inputs.append(item)
        stage.append({**item,'source_local':str(local),'source_host':'rog' if remote_origin else None,
                      'source_remote':remote_origin,'preparation_read':expected is None})
        return {'staged_name':name,**identity}
    fixedmeta={
       'BASE_PROTOCOL':BASE/'REAL_PROTOCOL_FROZEN.json',
       'BASE_TOP_RESULT':baseout/'RESULT.json',
       'BASE_H_START':BASE/'real_execution_v1/H_ORIGINAL_START.json',
       'BASE_H_TERMINAL':BASE/'real_execution_v1/H_ORIGINAL_TERMINAL.json',
       'CASE_PROTOCOL':scientific_root/'REAL_PROTOCOL_FROZEN.json',
       'CASE_TOP_RESULT':output/'RESULT.json',
       'CASE_H_START':event_root/'H_ORIGINAL_START.json',
       'CASE_H_TERMINAL':event_root/'H_ORIGINAL_TERMINAL.json',
       'PREPARE_SEAL':baseout/'prepare/PHASE_SEAL.json','PREPARE_RESULT':baseout/'prepare/RESULT.json',
       'ACTUAL_SEAL':output/'actual/PHASE_SEAL.json','ACTUAL_RESULT':output/'actual/RESULT.json',
       'ORIGIN_SEAL':output/phase/'PHASE_SEAL.json','ORIGIN_RESULT':output/phase/'RESULT.json'}
    for role,path in fixedmeta.items():
        evidence[role]=add(role+'.json',path);metadata_read+=evidence[role]['bytes']
    actual=top['phases']['actual']
    for role,key in [('AXIS','axis'),('PARENT_Q','scores')]:
        ref=prep['files'][key];evidence[role]=add(role+Path(ref['path']).suffix,
            baseout/'prepare'/Path(ref['path']).name,ref,ref['path'])
    for role,key in [('OBSERVED_PARENT_Q','parent_q'),('PARENT_ACTIONS','parent_actions'),
                     ('CANDIDATE_Q','candidate_q'),('CANDIDATE_ACTIONS','candidate_actions'),
                     ('ACTUAL_ROWS','actual_rows')]:
        ref=actual['files'][key];evidence[role]=add(role+Path(ref['path']).suffix,
            output/'actual'/Path(ref['path']).name,ref,ref['path'])
    candidate_ref=top['phases'][phase]['files']['candidate']
    candidate_path=(R/'body_materialized/ORIGINAL_QP_BODY196.f64le') if label=='original_qp' else output/phase/'CANDIDATE_BODY196.f64le'
    candidate=candidate_path.read_bytes();body_byte_reads+=len(candidate)
    assert pin(candidate)=={k:candidate_ref[k] for k in ('bytes','sha256')}
    add('PARENT_BODY196.f64le',parent_path,prep['files']['parent'],prep['files']['parent']['path'])
    add('CANDIDATE_BODY196.f64le',candidate_path,candidate_ref,candidate_ref['path'])
    add('IMMUTABLE_HEADER.bin',R/'IMMUTABLE_HEADER.bin')
    for name in ['stage.so','HIA_SOURCE.hepta','HIA_CORE.json','HIA_BUILD.json','HIA_PRIOR_RESULT.json','EXPECTED_TOOL_CONTRACTS.json']:
        add(name,OLD/'inputs'/name)
    parent_view=header_prefix+parent;candidate_view=header_prefix+candidate
    mid_view=header_prefix+candidate[:1536]+parent[1536:]
    quality_bytes=sum(x['bytes'] for x in evidence.values());assert quality_bytes<=3*1024*1024
    assert sum(x['bytes'] for x in inputs)<=4*1024*1024 and len({x['path'] for x in inputs})==len(inputs)
    event='wsp0b80-hia-b49-saved-quality-'+label+'-v1'
    protocol=dict(schema='hepta.hia-b49-saved-quality-formal-bridge.v1',status='DRAFT_SOURCE_REVIEW_ONLY',
       execution_authorized=False,native_load_authorized=False,event=event,case=label,epoch=event+'-epoch-0',
       host='x230',root=REMOTE+'/'+label,state_root=oldp['state_root'],
       idempotency_key=event+'-reviewed-once',sources=sourcepins,inputs=inputs,
       parent_body=pin(parent),candidate_body=pin(candidate),parent_view=pin(parent_view),
       candidate_view=pin(candidate_view),intermediate_view=pin(mid_view),
       runtime=oldp['runtime'],runtime_config=oldp['runtime_config'],native_kernel=oldp['native_kernel'],
       runtime_build=oldp['runtime_build'],resource_contract=oldp['resource_contract'],
       runtime_build_scope='historical original build identity and its then-zero prior execution count; this binary has since completed the earlier READ49 formal bridge',
       slot_fault_qualification={k:None for k in ('protocol','result','start','terminal')},
       pending_qualification_binding={'must_fill_before_actual_protocol_freeze':True,
          'root':qualroot,'event_key':qprotocol['event_key'],'shared_source_pins':qualsources,
          'required_four_retained_files':['SLOT_QUALIFICATION_PROTOCOL.json','SLOT_QUALIFICATION_RESULT.json',
             'SLOT_QUALIFICATION_START.json','SLOT_QUALIFICATION_TERMINAL.json'],
          'total_four_file_reserve_bytes':65536,'no_reexecution_inside_transaction':True,
          'rechecked_before_first_native_or_MCP_call':True},
       quality_candidate_phase=phase,quality_evidence=evidence,
       calls={'native':2,'MCP_tools':14,'responding_RPC':16,'initialized_notifications':1,
              'new_forward':0,'new_encoder':0,'new_LP':0,'new_DP':0,'new_PMF':0,'new_HIA_emit_or_verify':0},
       authority={'basis':'explicit_review_required_before_event','native_library_reuse_not_permission':True,
                  'existing_controller_config_unchanged':True,'new_private_session_per_case':True,
                  'live_v9_export_claimed':False,'production_adoption_authorized':False},
       numeric_scope={'layout':'BODY196 directly: W2 all192 then b2 four; no parameter arithmetic in native/MCP',
          'mutable_indices':list(range(144,192))+[195],'protected_words':147,
          'W2_patch_indices':[144,191],'b2_patch_index':3,'header_prefix_bytes':len(header_prefix),
          'safetensors_bytes':len(parent_view),'wire_bytes':4376,'native_output_bytes':1568},
       quality_scope={'derived_from_full_saved_Q_actions_masks_teacher_axis':True,
          'saved_Q_first_legal_checks':2472,'parameter_squared_differences':49,
          'input_max_bytes':3*1024*1024,'every_Q_word_finite_checked':True,
          'manual_quality_boolean_not_used':True,'same_prior_177_exposed_own_law_only':True,
          'no_new_BLAS_or_sigmoid_execution':True,'independent_law_or_new_world_claimed':False,
          'host_evidence_trust_not_hia_or_server_enforcement':True,
          'research_realization_is_not_production_NDU':True},
       failure_policy={'UNKNOWN_replay':False,'candidate_parent_epoch_generation_CAS_required':True,
          'confirmed_inverse_manifests_restored_reverse_order':True,'native_inverse_prepared_at_generation0':True,
          'always_restore_full_parent_even_research_acceptance':True,
          'emergency_host_recovery_means_mechanism_failed':True,
          'cleanup_only_confirmed_artifacts_within_14_tools':True,
          'no_retry_or_permission_profile_expansion':True,
          'on_disk_HEAD_and_its_actual_artifact_are_authoritative':True,
          'unknown_or_partial_recovery_artifact_is_unresolved_not_success':True,
          'scope_single_writer_catchable_exceptions_not_arbitrary_crash_or_power_loss':True},
       acceptance={'mechanism_durable_exit0_and_full_original_logs_required':True,
          'native_forward_is_unique_MCP_replacement_source':True,
          'formal_restore_equals_native_inverse_equals_full_parent':True,
          'decision_not_prediction_predeclared_in_protocol':True,
          'eligible_for_adoption':False,'production_NDU':False})
    write(dest/'PROTOCOL_DRAFT.json',enc(protocol));write(dest/'STAGE_INPUT_INDEX_DRAFT.json',enc(stage))
    request={'host':'x230','executable':'/usr/bin/python3',
        'args':['-I','-B',REMOTE+'/'+label+'/launch.py','FINAL_PROTOCOL_SHA_PENDING_REVIEW','--reviewed-once'],
        'cwd':REMOTE+'/'+label,'idempotency_key':protocol['idempotency_key'],
        'timeout_seconds':75,'memory_max_bytes':1610612736,'cpu_quota_percent':100,'nice':15}
    write(dest/'H_REQUEST_DRAFT.json',enc(request))
    cases.append({'case':label,'original_science_event':top['event_key'],
      'original_candidate':candidate_ref,'protocol':pin((dest/'PROTOCOL_DRAFT.json').read_bytes()),
      'quality_input_bytes':quality_bytes,'staged_input_bytes':sum(x['bytes'] for x in inputs),
      'staged_input_files':len(inputs),'qualification_files_not_yet_generated':4,
      'parameter_byte_packaging_no_decode':True})
ledger={'source_only':True,'metadata_bytes_read':metadata_read,'saved_parameter_bytes_read_for_view_SHA_only':body_byte_reads,
 'Q_actions_axis_arrays_not_read_by_this_preparation':True,'no_models_native_MCP_quality_gate_executed':True,
 'cases':cases,'sequential_two_once_events':'ROOT approval required; stop remaining case on mechanism failure or UNKNOWN',
 'total_prescribed_if_both_complete':{'native_calls':4,'MCP_tools':28,'responding_RPC':32,'initialized_notifications':2,
                                    'saved_first_legal_checks':4944,'new_forward':0}}
write(R/'METADATA_PREPARATION_RECEIPT.json',enc(ledger));print(json.dumps(ledger))
