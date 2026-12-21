"""Read saved bytes and receipts only: never import compiler, worker, or norm code."""
import datetime
import hashlib
import json
import math
from pathlib import Path
import struct
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
AUTHOR = ROOT/'native_exact_r4_preparation'
EXECUTION = AUTHOR/'native_execution_v1'
AUX = ROOT/'neuron_audit/native_r4_math_aux_v1'
PROTO_SHA = '3af18c9bc51e690e7b2dc294817003145b4df14203114c87862e14244d17cf35'
COUNTERS = {
    'assembly_calls': 1, 'emission_calls': 1, 'compile_wrapper_calls': 1,
    'target_ELF_load_intents': 1, 'target_ELF_loads_returned': 1,
    'target_call_intents': 76, 'target_calls_returned': 76,
    'valid_target_calls': 32, 'invalid_target_calls': 44,
    'host_binding_intents': 32, 'host_binding_returns': 32,
    'fegetenv_call_intents': 228, 'fegetenv_calls_returned': 228,
    'fesetenv_call_intents': 76, 'fesetenv_calls_returned': 76,
    'process_global_handle_acquisitions': 1,
    'reference_norm_evaluations': 0, 'fixture_constructor_calls': 0,
    'model_calls': 0, 'training_steps': 0, 'Actor_calls': 0, 'DP_calls': 0,
    'NDU_calls': 0, 'checkpoint_candidates': 0, 'weight_edits': 0, 'candidate_search_calls': 0,
}
BASE = set(COUNTERS) | {'schema', 'passed', 'failure', 'own_CPU_seconds',
    'completed_child_CPU_seconds', 'own_maxrss_KiB', 'child_maxrss_KiB', 'wall_seconds',
    'NDU_quality_admission', 'production_admission', 'automatic_retry', 'completed_utc'}
COMPLETE = {'kernel_sha256', 'kernel_bytes', 'native_cases_passed', 'native_coordinate_outputs',
    'complete_norm_outputs', 'within_radius4_outputs', 'outside_radius4_outputs',
    'synthetic_inputs_only', 'checkpoint_or_quality_qualification', 'fenv_scope',
    'source_defined_machine_emissions', 'shared_links', 'linker_identity_queries',
    'source_defined_full196_arithmetic_counts'}


def need(value, message):
    if not value: raise ValueError(message)


def read(path): return Path(path).read_bytes()


def sha(raw): return hashlib.sha256(raw).hexdigest()


def parse(path): return json.loads(read(path))


def checked(item, base=None):
    path = (Path(base)/item['path']) if base else Path(item['path'])
    need(path.is_file() and not path.is_symlink(), 'regular pinned input '+str(path))
    value = read(path)
    need(len(value) == item['bytes'] and sha(value) == item['sha256'], 'pin '+str(path))
    return value


def integer(value, expected, label):
    need(type(value) is int and value == expected, label)


def finite(value, label):
    need(type(value) in (int, float) and math.isfinite(value) and value >= 0, label)


def main():
    wall, cpu = time.monotonic(), time.process_time()
    frozen = parse(HERE/'PROTOCOL_FROZEN.json')
    need(sha(read(__file__)) == frozen['reviewer_sha256'], 'review source frozen')
    out = HERE/'execution_v1'; out.mkdir(exist_ok=False)
    (out/'CLAIM.json').write_text(json.dumps({'key':frozen['key'], 'protocol_sha256':sha(read(HERE/'PROTOCOL_FROZEN.json'))}, sort_keys=True)+'\n')
    for item in frozen['observed_file_pins']: checked(item)
    closure = parse(HERE.parent/'VERIFIED_CLOSURE_PINS.json')
    need(len(closure) == 527 and len({x['path'] for x in closure}) == 527, 'original527 unique pins')
    for item in closure: checked(item)
    p = parse(AUTHOR/'PROTOCOL_FROZEN.json')
    need(sha(read(AUTHOR/'PROTOCOL_FROZEN.json')) == PROTO_SHA, 'author protocol')
    request = parse(AUTHOR/'REQUEST_FROZEN.json')
    need(sha(read(AUTHOR/'REQUEST_FROZEN.json')) == '7d1a79433a03aacef0cdf074831a20a2ace500ac27bf7fa30375ca0249ef724e', 'request')
    receipt = parse(EXECUTION/'REQUEST_AND_INPUTS.json'); claim = parse(EXECUTION/'CLAIM.json')
    need(receipt['request'] == request and receipt['request_sha256'] == sha(read(AUTHOR/'REQUEST_FROZEN.json')), 'request admission')
    need(receipt['protocol_sha256'] == claim['expected_protocol_sha256'] == request['protocol_sha256'] == PROTO_SHA, 'protocol identity chain')
    need(request['execution_key'] == p['execution_key'], 'unique key')
    review = parse(AUTHOR/'INDEPENDENT_REVIEW.json')
    need(review['review_status'] == 'PASS' and review['protocol_sha256'] == PROTO_SHA, 'preexecution admission')
    checked(request['independent_review'], AUTHOR)
    worker = parse(EXECUTION/'worker/RESULT.json'); launch = parse(EXECUTION/'LAUNCH_RESULT.json')
    need(set(worker) == BASE|COMPLETE, 'strict complete worker schema')
    need(worker['schema'] == 'hepta.full196-f64-r4.native-qualification.v1' and worker['passed'] is True and worker['failure'] is None, 'worker success')
    for k,v in COUNTERS.items(): integer(worker[k], v, k)
    for k in ('own_CPU_seconds','completed_child_CPU_seconds','wall_seconds'): finite(worker[k], k)
    for k in ('own_maxrss_KiB','child_maxrss_KiB'): need(type(worker[k]) is int and worker[k]>=0, k)
    for k in ('NDU_quality_admission','production_admission','automatic_retry','checkpoint_or_quality_qualification'): need(worker[k] is False, k)
    need(worker['synthetic_inputs_only'] is True, 'synthetic-only scope')
    stamp = datetime.datetime.fromisoformat(worker['completed_utc']); need(stamp.utcoffset() == datetime.timedelta(0), 'UTC terminal')
    exact={'native_cases_passed':76,'native_coordinate_outputs':6272,'complete_norm_outputs':32,
           'within_radius4_outputs':19,'outside_radius4_outputs':13,'source_defined_machine_emissions':2,
           'shared_links':1,'linker_identity_queries':1}
    for k,v in exact.items(): integer(worker[k],v,k)
    source_counts={'coordinates':6272,'u53_products':18816,'u64_small_multiplications':75264,'wide_limb_iterations':1241856}
    need(worker['source_defined_full196_arithmetic_counts']==source_counts and all(type(v) is int for v in worker['source_defined_full196_arithmetic_counts'].values()), 'source-derived work count, not newly instrumented')
    need(worker['fenv_scope']=='observed MXCSR and x87 control word equality only; full snapshots retained', 'FENV scope')
    checked(launch['worker_result'], EXECUTION)
    for k in ('passed','worker_result_schema_valid','worker_terminal_complete','immutable_inputs_verified_after_terminal','actual_observed_CPU_within_30s'): need(launch[k] is True,k)
    for k in ('automatic_retry','production_admission','NDU_quality_admission'): need(launch[k] is False,k)
    need(launch['failure'] is None and launch['stop_reason'] is None and launch['worker_result_parse_error'] is None, 'clean terminal')
    need(launch['protocol_sha256']==PROTO_SHA and launch['execution_key']==p['execution_key'], 'launcher identity')
    for k,v in [('child_returncode',0),('raw_wait_status',0),('unique_fork_started',1)]: integer(launch[k],v,k)
    need(launch['work_accounting']=='complete_result_and_paired_counters' and launch['worker_counters']==COUNTERS
         and all(type(v) is int for v in launch['worker_counters'].values()), 'paired complete accounting')
    finite(launch['child_group_wall_seconds'],'groupwall'); need(launch['child_group_wall_seconds']<=45,'groupwall threshold')
    wc=worker['own_CPU_seconds']+worker['completed_child_CPU_seconds']; finite(wc,'workerCPU'); need(wc<=30,'workerCPU threshold')
    finite(launch['wait4_usage']['CPU_seconds'],'wait4CPU'); need(launch['wait4_usage']['CPU_seconds']<=30,'wait4CPU threshold')
    need(abs(launch['worker_reported_self_plus_reaped_children_CPU_seconds']-wc)<1e-12,'workerCPU receipt match')
    finite(launch['launcher_own_usage']['CPU_seconds'],'launcherCPU')
    manifest = json.loads(checked(p['input_manifest'],p['input_root']))
    cases = manifest['cases']; calls = parse(EXECUTION/'worker/CALL_RESULTS.json')
    aux_result = parse(AUX/'execution_v1/RESULT.json'); aux_cases = parse(AUX/'execution_v1/CASE_RESULTS.json')
    aux_review = parse(AUX/'INDEPENDENT_AUX_REVIEW.json')
    checked(aux_review['independent_result']); need(aux_review['author_protocol_sha256']==PROTO_SHA,'independent math provenance')
    need(len(cases)==len(calls)==76 and len(aux_cases)==32,'fixed complete case lists')
    statuses={}; valid=0; within=0; rejected=0; bytes_compared=0
    for i,(case,call) in enumerate(zip(cases,calls)):
        integer(case['index'],i,'case sequence'); integer(call['index'],i,'call sequence')
        need(parse(EXECUTION/('worker/case%03d.json'%i))==call,'per-case receipt equals aggregate')
        need(call['name']==case['name'] and call['kind']==case['kind'],'same fixed case')
        integer(call['return_word'],case['expected_native_status'],'native status'); integer(call['expected_return'],case['expected_native_status'],'expected status')
        output=checked(call['output'],EXECUTION/'worker'); expected=checked(case['expected_output'],p['input_root'])
        need(len(output)==case['output_bytes'] and output==expected,'complete output bytes')
        bytes_compared+=len(output); statuses[str(call['return_word'])]=statuses.get(str(call['return_word']),0)+1
        for k in ('passed','complete_expected_output_equal','input_and_binding_unchanged','all_canaries_unchanged','controls_unchanged'): need(call[k] is True,'recorded checked invariant '+k)
        need(call['owner_or_model_quality_admitted'] is False,'no quality/owner admission')
        fenv=[bytes.fromhex(call[k]) for k in ('fenv_before_hex','fenv_after_hex','fenv_restored_hex')]
        need(all(len(v)==32 for v in fenv),'three complete fenv snapshots')
        control=[{'mxcsr':int.from_bytes(v[28:32],'little'),'x87_control_word':int.from_bytes(v[0:2],'little')} for v in fenv]
        need(control[0]==control[1]==control[2] and call['control_states']==control,'independent raw FENV decode')
        if case['kind']=='valid':
            valid+=1; head=struct.unpack_from('<10Q',output)
            need(head[0]==int.from_bytes(b'R4F_DONE','little') and head[1:5]==(1,196,16,2148) and head[6:8]==(66,196) and head[9]==4206,'complete output header')
            need(head[5] in (0,1) and head[8] in (0,1,2) and head[5]==int(head[8]!=2),'status/gate distinct')
            need(output[512:768]==checked(case['expected_header'],p['input_root']),'output binding echo')
            need(output==read(AUX/('execution_v1/case%03d.INDEPENDENT_EXPECTED.bin'%i)),'independently frozen full2048 reference')
            need(aux_cases[i]['index']==i and aux_cases[i]['name']==case['name'] and aux_cases[i]['output']['sha256']==sha(output),'aux case provenance')
            need(aux_cases[i]['within_radius4'] is case['expected_within_radius4'],'independent gate match')
            integer(call['within_radius4'],int(case['expected_within_radius4']),'within bit'); integer(call['completed_coordinates'],196,'completed196')
            need(call['complete_math_output'] is True and call['radius_gate_admitted'] is case['expected_within_radius4'],'complete mathematical gate')
            within+=head[5]
        else:
            rejected+=1; need(output==bytes((37*j+165)&255 for j in range(len(output))),'full refusal sentinel unchanged')
            need(call['complete_output_unchanged'] is True and call['complete_math_output'] is False and call['radius_gate_admitted'] is False and call['within_radius4'] is None,'refusal status')
            integer(call['completed_coordinates'],0,'no refusal coordinate completion')
    need((valid,within,rejected)==(32,19,44),'case totals')
    events=[json.loads(x) for x in (EXECUTION/'worker/ATTEMPTS.jsonl').read_text().splitlines()]
    need(len(events)==154 and events[0]['phase']=='before_assembly' and events[1]['phase']=='before_ELF_load','one build/load and76 intent-return pairs')
    for i in range(76):
        a,b=events[2+2*i:4+2*i]
        need(a['phase']=='before_target_call' and b['phase']=='target_return' and a['case']==b['case']==i,'exact paired sequence')
        integer(a['next_intent'],i+1,'durable next-intent'); need(a['wire_sha256']==cases[i]['wire']['sha256'],'intent binds exact input')
        integer(a['target_call_intents'],i,'before-intents'); integer(a['target_calls_returned'],i,'before-returns')
        integer(b['target_call_intents'],i+1,'after-intents'); integer(b['target_calls_returned'],i+1,'after-returns')
        integer(b['fegetenv_calls_returned'],3*(i+1),'fenv reads'); integer(b['fesetenv_calls_returned'],i+1,'fenv restores')
        need(b['return_word']==calls[i]['return_word'] and b['passed'] is True,'paired return success')
    for e in events:
        for k,v in COUNTERS.items(): need(type(e[k]) is int and 0<=e[k]<=v,'bounded durable counter '+k)
    launch_events=[json.loads(x) for x in (EXECUTION/'LAUNCH_EVENTS.jsonl').read_text().splitlines()]
    need(sum(x['phase']=='before_unique_fork' for x in launch_events)==sum(x['phase']=='unique_child_started' for x in launch_events)==1,'one fork recorded')
    commands=parse(EXECUTION/'worker/COMMAND_LOG.json'); need(len(commands)==2,'one linker query plus one shared link')
    for c in commands:
        integer(c['returncode'],0,'linker completed'); need(c['status']=='completed' and c['stdout_complete'] is True and c['stderr_complete'] is True,'complete tool capture')
        need(len(bytes.fromhex(c['stdout_hex']))==c['stdout_total_bytes'] and len(bytes.fromhex(c['stderr_hex']))==c['stderr_total_bytes'],'complete tool stream bytes')
    build=parse(EXECUTION/'worker/BUILD_RECEIPT.json'); emission=parse(EXECUTION/'worker/EMISSION_RECEIPT.json')
    elf=read(EXECUTION/'worker/full196_f64_radius4.so')
    need(len(elf)==worker['kernel_bytes']==build['artifact_bytes']==50936 and sha(elf)==worker['kernel_sha256']==build['artifact_sha256']=='107fb9f351f9858162cc3024171357cc6322ced4006c85711c12e81a15595851','ELF identity without load')
    need(emission['source_sha256']==p['generated_source']['sha256'] and emission['object_sha256']==build['object_sha256'],'emission/build source chain')
    report=dict(review_status='PASS_SAVED_EXECUTION_WITH_STATED_OBSERVATION_SCOPE',
        protocol_sha256=PROTO_SHA, request_sha256=sha(read(AUTHOR/'REQUEST_FROZEN.json')),
        launch_result_sha256=sha(read(EXECUTION/'LAUNCH_RESULT.json')),worker_result_sha256=sha(read(EXECUTION/'worker/RESULT.json')),
        frozen_closure_pins_verified=527,saved_execution_and_auxiliary_pins_verified=len(frozen['observed_file_pins']),
        native_output_files_checked=76,native_output_bytes_compared=bytes_compared,
        independent_full2048_reference_files_matched=32,valid=32,within=19,outside=13,rejected=44,status_histogram=statuses,
        complete_fenv_snapshots_decoded=228,actual_target_intent_return_pairs=76,
        canary_and_immutable_input_scope='76 true assertions from the source-pinned actual worker receipts; full canary/input-buffer before-after dumps were not retained, so no independent raw-byte reproof of those memory assertions is claimed.',
        fenv_scope='Only raw MXCSR and x87 control words independently decoded; no universal floating-environment proof.',
        normal_child_scope='Normal wait4 reap and two complete linker receipts; sampled process-tree limitations retained.',
        model_quality_or_production_admission=False,reviewer_native_calls=0,reviewer_reference_norm_evaluations=0,
        reviewer_host_fixture_reconstructions=0,reviewer_compiler_or_scientific_imports=0,
        reviewer_model_training_solver_candidate_calls=0,author_key_replayed=False,
        actual_CPU_seconds=dict(launcher=launch['launcher_own_usage']['CPU_seconds'],wait4=launch['wait4_usage']['CPU_seconds'],
            total_nonduplicated=launch['launcher_own_usage']['CPU_seconds']+launch['wait4_usage']['CPU_seconds'],worker_included_in_wait4=wc),
        reviewer_CPU_seconds=time.process_time()-cpu,reviewer_wall_seconds=time.monotonic()-wall)
    (out/'INDEPENDENT_EXECUTION_REVIEW.json').write_text(json.dumps(report,sort_keys=True,indent=2,allow_nan=False)+'\n')
    print(json.dumps(report,sort_keys=True))


if __name__=='__main__': main()
