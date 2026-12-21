"""Create the reviewable existing-e6 package, without native or model execution."""
from pathlib import Path
import ast,hashlib,json,os,shutil,time

ROOT=Path(__file__).resolve().parent
OUT=ROOT/'frozen'
REMOTE='/home/qian-qi/.local/state/hepta-research/wsp4f65-e6-native-owner-20261221-v1'
KEY='wsp4f65-e6-native-owner-existing-20261221-v1'

def digest(raw):return hashlib.sha256(raw).hexdigest()
def raw_json(path):return json.loads(path.read_bytes())
def encode(value):return (json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False)+'\n').encode()
def pin(path,relative):
    raw=path.read_bytes();return {'path':relative,'bytes':len(raw),'sha256':digest(raw)}
def put(path,raw):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    os.chmod(path,0o600)
def copy(source,target):put(OUT/target,source.read_bytes())

def main():
    start=time.process_time();wall=time.monotonic()
    if OUT.exists():raise RuntimeError('create-only actual frozen directory already exists')
    controls=raw_json(ROOT/'qualification/actual_control_v1/RESULT.json')
    prep=raw_json(ROOT/'actual_inputs_v1/RESULT.json')
    host=raw_json(ROOT/'host_received/host_execution_v1/LAUNCH_RESULT.json')
    if not (controls['passed'] is True and prep['completed'] is True and host['passed'] is True):
        raise RuntimeError('preparation, pure controls and host6 must be complete')
    if any(controls[k]!=0 for k in ['real_native_calls','target_ELF_loads','MCP_launches','quality_forwards','new_real_model_candidates']):
        raise RuntimeError('pure-control scope changed')
    OUT.mkdir(mode=0o700)
    for folder in ['source','inputs','installation','support/runtime_source']:
        for source in sorted((ROOT/folder).rglob('*')):
            if source.is_file() and '__pycache__' not in source.parts:
                copy(source,str(source.relative_to(ROOT)))
    for name in ['actual_worker.py','launch_actual_once.py','METHOD_FOR_REVIEW_ZH.md']:
        copy(ROOT/name,name)
    for source in sorted((ROOT/'actual_inputs_v1').iterdir()):
        if source.is_file():copy(source,'actual_inputs/'+source.name)
    selections={
        'support/CORE8_SOURCE_IDENTITY.json':ROOT/'support/CORE8_SOURCE_IDENTITY.json',
        'support/ADAPTER_SOURCE_IDENTITY.json':ROOT/'support/ADAPTER_SOURCE_IDENTITY.json',
        'support/ACTUAL_PREPARATION_FROZEN.json':ROOT/'ACTUAL_PREPARATION_FROZEN.json',
        'support/ACTUAL_CONTROLS_FROZEN.json':ROOT/'ACTUAL_CONTROLS_FROZEN.json',
        'support/ACTUAL_CONTROL_RESULT.json':ROOT/'qualification/actual_control_v1/RESULT.json',
        'support/HOST_PROTOCOL_FROZEN.json':ROOT/'host_frozen/PROTOCOL_FROZEN.json',
        'support/HOST_INDEPENDENT_PREREVIEW.json':ROOT/'host_frozen/INDEPENDENT_REVIEW.json',
        'support/HOST_PARENT_RESULT.json':ROOT/'host_received/host_execution_v1/LAUNCH_RESULT.json',
        'support/HOST_WORKER_RESULT.json':ROOT/'host_received/host_execution_v1/worker/RESULT.json',
        'support/HOST_INDEPENDENT_EXECUTION_REVIEW.json':ROOT.parent/'pocket4_audit/native_owner_host_review/postexecution/execution_v2/INDEPENDENT_EXECUTION_REVIEW.json',
        'support/CACHED_E6_AUX_PROTOCOL.json':ROOT.parent/'neuron_audit/cached_e6_quality_binding_aux/PROTOCOL_FROZEN.json',
        'support/CACHED_E6_AUX_RESULT.json':ROOT.parent/'neuron_audit/cached_e6_quality_binding_aux/execution_v1/RESULT.json',
        'support/ACTUAL_PREPARATION_AND_CONTROL_TOOL_RECEIPTS.json':ROOT/'support/ACTUAL_PREPARATION_AND_CONTROL_TOOL_RECEIPTS.json',
    }
    for target,source in selections.items():copy(source,target)
    for source in sorted((OUT/'source').glob('*.py')):ast.parse(source.read_bytes(),filename=str(source))
    for name in ['actual_worker.py','launch_actual_once.py']:ast.parse((OUT/name).read_bytes(),filename=name)
    fact=raw_json(OUT/'actual_inputs/ACTUAL_INPUT_FACTS.json')
    problem=raw_json(OUT/'actual_inputs/PROBLEM_SPEC.json')
    hp=raw_json(OUT/'support/HOST_PROTOCOL_FROZEN.json')
    cfg=raw_json(OUT/'actual_inputs/RUNTIME_CONFIG.json')
    profile=raw_json(OUT/'installation/patch.profile.json')
    core=raw_json(OUT/'support/CORE8_SOURCE_IDENTITY.json')
    adapter=raw_json(OUT/'support/ADAPTER_SOURCE_IDENTITY.json')
    host_review=raw_json(OUT/'support/HOST_INDEPENDENT_EXECUTION_REVIEW.json')
    if host_review['review_status']!='PASS_SAVED_HOST6_EXECUTION_ONLY':raise RuntimeError('host posterior status')
    cases=json.loads(json.dumps(fact['cases']))
    for case in cases:
        for field in ['wire','header','expected']:case[field]['path']='actual_inputs/'+case[field]['path']
    counters={
        'libc_handles':1,'elf_load_started':2,'elf_load_returned':2,
        'native_started':2,'native_returned':2,'fenv_get_started':6,'fenv_get_returned':6,
        'fenv_set_started':2,'fenv_set_returned':2,
        'cached_binding_started':1,'cached_binding_returned':1,
        'MCP_launch_started':1,'MCP_launch_ready':1,'MCP_requests_started':6,'MCP_requests_returned':6,
        'MCP_wire_send_started':7,'MCP_wire_send_returned':7,'MCP_EOF_started':1,'MCP_EOF_returned':1,
        'owner_operations_started':2,'owner_operations_verified':2,'whole_gzip_readbacks_verified':2}
    expected={
        'candidate_whole_gzip_sha256':fact['e6_gzip_sha256'],'restored_whole_gzip_sha256':fact['r3_gzip_sha256'],
        'quality_admitted':False,'restored_exact_original_gzip':True,'historical_R3_protection_failures_retained':2,
        'actual_native_calls_verified':4,'direct_native_calls':2,'owner_native_calls':2,
        'immutable_artifact_copies':2,'new_parameter_candidates':0,'new_quality_evaluations':0,
        'owner_model_parses_source_derived_normal_path':14,'owner_source_Q_norms_source_derived_normal_path':7,
        'owner_Q_norm_square_terms_source_derived':1029,'owner_internal_quality_transaction':False,
        'source_derived_counts_not_instrumented':True,'production_eligible':False}
    kernel={'abi':profile['abi'],'profile_sha256':digest((OUT/'installation/patch.profile.json').read_bytes()),
        'kernel_sha256':profile['kernel_sha256'],'hia_source_sha256':profile['source_sha256'],
        'compiler_implementation_sha256':profile['compiler_implementation_sha256']}
    host_pins=[]
    for local,remote in [
        ('support/HOST_PROTOCOL_FROZEN.json','host_frozen/PROTOCOL_FROZEN.json'),
        ('support/HOST_PARENT_RESULT.json','host_execution_v1/LAUNCH_RESULT.json'),
        ('support/HOST_WORKER_RESULT.json','host_execution_v1/worker/RESULT.json')]:
        host_pins.append(pin(OUT/local,REMOTE+'/'+remote))
    scope={
        'existing_real_parameter_candidates_reused':1,'new_parameter_candidates':0,'new_checkpoint_optimizations':0,
        'new_training_steps':0,'new_Actor_calls':0,'new_head_calls':0,'new_DP_calls':0,'new_quality_evaluations':0,
        'new_OOS_or_blind_samples':0,'new_assembler_calls':0,'new_compiler_calls':0,
        'direct_native_calls':2,'owner_native_calls':2,'total_actual_native_calls':4,
        'prior_desktop_synthetic_native_calls_separately_accounted':6,
        'cached_fixed177_all_previously_exposed':True,'cached_quality_is_rejection':True,
        'historical_R3_is_restoration_identity_only':True,'original_R196_is_geometry_reference':True,
        'unchanged_F64_B49_required':True,'no_f32_cohort_owner_substitution':True,
        'owner_internal_atomic_NDU_transaction':False,'production_eligible':False}
    p={'schema':'hepta.e6-owner.existing-artifact-actual-protocol.v1','execution_key':KEY,
        'frozen_root':REMOTE+'/frozen','execution_root':REMOTE+'/execution_v1','state_dir':REMOTE+'/execution_v1/state',
        'python_executable':'/usr/bin/python3.12','cpu_affinity':[47],'nice':19,
        'parent_cpu_seconds':10,'parent_address_space_bytes':256<<20,
        'worker_cpu_seconds':30,'worker_address_space_bytes':1<<30,'worker_maximum_file_bytes':16<<20,
        'worker_wall_seconds':120,'adopted_reap_wait_seconds':5,'minimum_free_bytes':32<<20,
        'runtime_binary':{'path':'/home/qian-qi/.local/state/hepta-research/wsp4f65-runtime-repair-20261221-v2/frozen-built-binary-v1/hepta-runtime-all-features',
            'bytes':122730080,'sha256':'84a727e0aaba7f75749e8241ecee43ccec3bec1d3e044b319ab288d3c70c92ec',
            'source_commit':'482d393f9ff737e76080cdcb25a6629f0852a3ce'},
        'host_files':hp['host_files'],'host_execution_pins':host_pins,'kernels':hp['kernels'],'cases':cases,
        'host_identity_scope':hp['host_pin_scope'],
        'core8_sha256':core['core8_sha256'],'adapter_source_sha256':adapter['adapter_source_sha256'],
        'patch_kernel_identity':kernel,'controller_workspace_roots':cfg['controller_workspace_roots'],
        'patch_request_id':digest((KEY+':patch').encode()),'restore_request_id':digest((KEY+':restore').encode()),
        'cached_quality_result_sha256':problem['cached_quality_result_sha256'],
        'cached_executed_protocol_sha256':'436e4600e7549001c39ef023b7a8753a3532cd1b5e5d3f68d6307abf494b3fa2',
        'counter_caps':counters,'expected_transaction_scalars':expected,'scope':scope,
        'source_roles':{'geometry':'original R196 at SHARED_PARAMETERS[490:686]',
            'restore_source':'R3 q0[0:147] plus unchanged literal B49[441:490]; old active failures=2',
            'target':'whole original e6 gzip; 147 F32 widened exactly plus literal B49; known fixed177 rejection'},
        'acceptance_order':['fixed complete closure','old executed e6 metadata chain and46686/49 passed',
            'native original parent-centered exact dyadic box selected equals e6',
            'native original R full196 squared distance <=16 with fixed B49 contribution',
            'owner original full literal-Q transport/nonQ/identity/native gates',
            'entire e6 gzip byte readback','fixed full177 cached rejection','explicit original R3 gzip byte restore',
            'entire restored byte readback','normal MCP EOF and exact paired counters','strict normal parent reap'],
        'failure_policy':'first failed stage stops subsequent owner work; retain every intent/result; unknown work is not zero; no same-key retry; no fallback/retune or production promotion',
        'quality_binding':'whole e6 gzip byte identity plus terminal->parent->envelope->executed436e->two laws/177 metadata; original49 true, full177 root/state vs R3 false',
        'R4_and_transport_are_distinct':True,'original_radius_squared':16,
        'preparation_accounting':{'host_reference_rows':147,'F32_lift_word_checks':147,'new_host_R4_norms':0,
            'new_host_quality_calls':0,'input_preparation_CPU_seconds':prep['CPU_seconds'],
            'pure_control_CPU_seconds_self':controls['CPU_seconds_self'],'pure_control_CPU_seconds_child_trees':controls['CPU_seconds_child_trees'],
            'pure_control_fake_parents':4,'pure_control_fake_workers':4,'pure_control_fake_orphans':1,
            'pure_control_binding_checks':len(controls['binding_checks']),'pure_control_terminal_checks':len(controls['terminal_checks']),
            'prior_host6_wait4_CPU_seconds':host['wait4_cpu_seconds'],'prior_host6_parent_CPU_measured':False},
        'normal_path_cost_notes':{'Python_model_JSON_parses':0,'Python_new_host_norms':0,
            'cached_metadata_JSON_parses_per_worker':15,'cached_metadata_hashes_per_worker':18,
            'Rust_model_JSON_parses_source_derived':14,'Rust_source_Q_exact_norms_source_derived':7,'Rust_Q_square_terms_source_derived':1029,
            'source_derived_counts_not_instrumented':True,'actual_native_cap':4,'ELF_load_cap':4,
            'MCP_requests':6,'MCP_wire_writes_including_notification':7,
            'worker_wait4_includes_normally_reaped_MCP_child_CPU':True,'adopted_child_CPU_separate':True,
            'parent_CPU_measured_only_after_claim':True,'preclaim_hash_CPU_not_measured':True,
            'normal_path_CPU_budget_seconds':70,'wall_wait_is_not_an_end_to_end_hard_deadline':True},
        'readiness':{'requires_independent_review':True,'actual_key_consumed_at_freeze':False,
            'root_authorized_preparation_and_pure_controls':True,'no_actual_native_or_MCP_run_during_freeze':True}}
    for k in ['problem_sha256','r3_head_sha256','e6_head_sha256','r3_gzip_sha256','e6_gzip_sha256',
              'transport_squared_budget','cached_source_step_grid_hex']:p[k]=fact[k]
    p['files']=[pin(q,str(q.relative_to(OUT))) for q in sorted(OUT.rglob('*')) if q.is_file()]
    protocol=encode(p);put(OUT/'PROTOCOL_FROZEN.json',protocol)
    receipt={'schema':'hepta.e6-owner.actual-package-preparation.v1','protocol_sha256':digest(protocol),
        'protocol_bytes':len(protocol),'files':len(p['files']),'file_bytes':sum(x['bytes'] for x in p['files']),
        'CPU_seconds':time.process_time()-start,'wall_seconds':time.monotonic()-wall,
        'source_AST_checks':len(list((OUT/'source').glob('*.py')))+2,
        'new_native_calls':0,'new_MCP_launches':0,'new_model_JSON_parses':0,'new_norms':0,'new_candidates':0,
        'runtime_binary_copied':False,'actual_key_consumed':False}
    put(ROOT/'support/ACTUAL_FREEZE_RECEIPT.json',encode(receipt));print(json.dumps(receipt))

if __name__=='__main__':main()
