"""Freeze existing bytes and controls; never imports or invokes the native worker."""
from pathlib import Path
import ast, hashlib, json, os, resource, time

ROOT = Path(__file__).resolve().parent
START = time.monotonic()
CPU = time.process_time()

def canonical(value):
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False).encode()+b'\n'

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def pin(path, base=None):
    path = Path(path)
    raw = path.read_bytes()
    return dict(path=str(path if base is None else path.relative_to(base)), bytes=len(raw), sha256=digest(raw))

def put(path, value):
    raw = canonical(value)
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
    return dict(path=str(path), bytes=len(raw), sha256=digest(raw))

def main():
    if (ROOT/'PROTOCOL_FROZEN.json').exists():
        raise RuntimeError('create-only native protocol already exists')
    prep = json.loads((ROOT/'PREPARATION_PROTOCOL.json').read_bytes())
    manifest = json.loads((ROOT/'host_preparation_v1/INPUT_MANIFEST.json').read_bytes())
    result = json.loads((ROOT/'host_preparation_v1/RESULT.json').read_bytes())
    inventory = json.loads((ROOT/'upstream_inventory_v1/RESULT.json').read_bytes())
    terminal = json.loads((ROOT/'terminal_qualification_v1/RESULT.json').read_bytes())
    wire = json.loads((ROOT/'wire_qualification_v1/RESULT.json').read_bytes())
    if not (result['passed'] is True and result['failure'] is None
            and terminal['status']=='PASS' and terminal['check_count']==53
            and wire['status']=='PASS_SYNTHETIC_BYTE_BINDING'):
        raise RuntimeError('completed preparation and fixed synthetic controls required')
    if digest((ROOT/'PREPARATION_PROTOCOL.json').read_bytes()) != result['protocol_sha256']:
        raise RuntimeError('preparation terminal protocol binding')
    for old in prep['source_pins'].values():
        if pin(old['path']) != old: raise RuntimeError('frozen preparation source changed')
    if pin(prep['method']['path']) != prep['method']:
        raise RuntimeError('frozen preparation method changed')
    drivers = ['io_support.py','upstream_binding.py','binding_check.py','native_call_helpers.py',
               'worker_once.py','terminal_validation.py','launch_once.py']
    source = ['actual_wire.py','head_layout.py']
    for name in drivers+[f'source/{x}' for x in source]:
        ast.parse((ROOT/name).read_bytes(),filename=name)
    # Read literals only; do not import the worker, FENV helper, or emitter.
    literals = {}
    for node in ast.parse((ROOT/'terminal_validation.py').read_bytes()).body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            if node.targets[0].id in ('COUNTER_LIMITS','SOURCE_COUNTS','ARITHMETIC_SCOPE','EXECUTION_KEY','SCHEMA'):
                literals[node.targets[0].id] = ast.literal_eval(node.value)
    inputs=[]
    input_root=Path(prep['input_root'])
    for i,case in enumerate(manifest['cases']):
        if case['index']!=i or case['group_start']!=256*i or case['rows']!=min(256,48139-256*i):
            raise RuntimeError('one complete ascending partition')
        for role in ('wire','expected_header','expected_output'):
            expected=case[role]
            if pin(input_root/expected['path'],input_root)!=expected:
                raise RuntimeError('stored prepared byte identity')
            inputs.append(expected)
    if len(inputs)!=567 or sum(x['bytes'] for x in inputs)!=50649704:
        raise RuntimeError('complete prepared files')
    evidence={
        'protocol':'PREPARATION_PROTOCOL.json', 'claim':'host_preparation_v1/CLAIM.json',
        'result':'host_preparation_v1/RESULT.json', 'manifest':'host_preparation_v1/INPUT_MANIFEST.json',
        'wire_qualification_protocol':'WIRE_QUALIFICATION_PROTOCOL.json',
        'wire_qualification_claim':'wire_qualification_v1/CLAIM.json',
        'wire_qualification_result':'wire_qualification_v1/RESULT.json',
        'terminal_qualification_protocol':'TERMINAL_QUALIFICATION_PROTOCOL.json',
        'terminal_qualification_claim':'terminal_qualification_v1/CLAIM.json',
        'terminal_qualification_result':'terminal_qualification_v1/RESULT.json',
        'method':'METHOD_FOR_REVIEW_ZH.md', 'native_helper_origin':'REUSED_NATIVE_HELPERS.json',
        'freeze_source':'freeze_native_once.py',
    }
    p=dict(schema='hepta.n2-saved-exact-head.native-interop.protocol.v1',
        execution_key=literals['EXECUTION_KEY'],worker_result_schema=literals['SCHEMA'],
        preparation_root=str(ROOT),preparation_key=prep['preparation_key'],
        input_root=str(input_root),execution_root='/tmp/hepta4f65_n2_exact_head_interop_v1/native_execution_v1',
        cpu=8,nice=15,target_call_cap=189,batch_cap=256,groups=48139,states=76984,
        driver_files=[pin(ROOT/x,ROOT) for x in drivers],
        source_files=[pin(ROOT/'source'/x,ROOT/'source') for x in source],compiler_files=[],
        generated_source=inventory['input_roles']['HIA_SOURCE'],kernel=inventory['input_roles']['KERNEL'],
        upstream_inventory=pin(ROOT/'upstream_inventory_v1/RESULT.json'),
        host_files=inventory['host_files'],preparation_evidence={k:pin(ROOT/v) for k,v in evidence.items()},
        input_files=inputs,prepared_input_bytes=50649704,prepared_expected_scores_origin='already saved original N2 i1408 bytes; no new Python score calculation',
        counter_limits=literals['COUNTER_LIMITS'],source_defined_arithmetic_counts=literals['SOURCE_COUNTS'],
        arithmetic_count_scope=literals['ARITHMETIC_SCOPE'],
        scope=dict(new_native_calls=189,new_native_Q49_scores=144417,new_native_argmax_rows=48139,
            native_exact_products=7076433,Python_reference_score_products=0,new_Actor=0,new_DP=0,
            new_model_JSON_parses=0,new_checkpoint_candidates=0,new_parameter_search=0,
            new_F32_quantization=0,new_assembly=0,new_compiler_calls=0,new_link=0,new_ELF_load=1,
            saved_N2_unsafe_groups=223,saved_N2_unsafe_states=289,
            numerical_semantics='exact-real stored F32 Q147 times saved F64 H49; not NumPy Actor arithmetic',
            NDU_quality_admission=False,production_admission=False,automatic_retry=False),
        resources=dict(worker_CPU_soft_and_hard_seconds=30,worker_AS_bytes=1<<30,
            launcher_CPU_soft_and_hard_after_fork_seconds=10,launcher_AS_after_fork_bytes=256<<20,
            wall_from_unique_fork_seconds=120,cleanup_additional_seconds=5,outer_SIGKILL_seconds=130,
            per_regular_output_file_bytes=1<<20,worker_saved_file_write_intent_bytes=160<<20,
            worker_event_log_scope='small fixed 189-batch durable events; separate from saved-file aggregate cap and subject to 1MiB per-file limit',
            tmp_free_floor_bytes=512<<20,full_guarded_before_after_bytes=101371984,
            raw_native_output_bytes=28764400,worker_subprocesses_authorized=0,
            CPU_measurement='wait4 child self CPU plus separately reported parent CPU; worker reported CPU is not added twice',
            watchdog='sampled /proc PPID ancestry and retained PID/start identity; not cgroup cumulative quota'),
        acceptance=dict(normal_reap=True,strict_terminal_schema=True,complete_189_calls=True,
            complete_output_bytes_equal_saved_expected=True,complete_guarded_input_and_binding_unchanged=True,
            all_canaries_unchanged=True,FENV_control_words_observed_unchanged=True,
            all_48139_saved_actions_equal=True,all_76984_mapped_actions_equal=True,
            original_negative_safety_retained=True,
            safe_mask_failure_is_functional_expected_not_quality_pass=True,
            malformed_or_missing_terminal_is_unknown_work=True,
            first_mismatch_stops_later_batches=True),
        independent_review_required=True,root_admission_required=True,
        request_policy='Freeze exact argv and independent review pin only after review. This file does not consume the native key.',
        existing_qualification=dict(wire_byte_checks=11,terminal_control_checks=53,
            actual_preparation_calls=1,actual_preparation_native_calls=0,
            inherited_native_105_not_replayed=True))
    protocol=put(ROOT/'PROTOCOL_FROZEN.json',p)
    receipt=put(ROOT/'NATIVE_FREEZE_RECEIPT.json',dict(status='FROZEN_PENDING_INDEPENDENT_REVIEW',
        protocol=protocol,driver_count=len(drivers),source_count=len(source),prepared_file_count=len(inputs),
        original_role_count=len(inventory['input_roles']),host_count=len(inventory['host_files']),
        new_native_calls=0,new_model_calls=0,new_DPs=0,new_candidates=0,
        metadata_only_prepared_bytes_rehashed=50649704,process_cpu_seconds=time.process_time()-CPU,
        wall_seconds=time.monotonic()-START,
        execution_directory_exists=Path(p['execution_root']).exists()))
    print(json.dumps(dict(protocol=protocol,receipt=receipt),sort_keys=True))

if __name__=='__main__':main()
