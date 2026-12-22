"""Byte-only packaging of the reviewed READ49 bridge for the new X230 binary.

This does not import the bridge, load a native library, run the Runtime, or
perform model/DP/fit work. It retains the five previous sources unchanged.
"""
import ast
import difflib
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parent
BASE = '/home/qian/HeptaWspRead49F64Bridge0b80V1'
ROOT = BASE + '/hia_read49_bridge_v1'
EVENT = 'wsp0b80-hia-read49-x230-formal-bridge-v1'
KEY = 'wsp0b80-hia-read49-x230-formal-bridge-reviewed-once-v1'
RUNTIME = {
    'executable': '/home/qian/HeptaWspRead49X230Build0b80V1/retained/hepta-runtime',
    'bytes': 61627936,
    'sha256': '1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52',
}


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def dump(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n').encode()
    path.write_bytes(raw)
    return pin(raw)


def replace_once(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new)


def main():
    source = HERE / 'source'
    source.mkdir(exist_ok=True)
    names = ['common.py', 'launch.py', 'mcp_bounded.py', 'native_stage.py', 'run_bridge.py']
    old = {n: (HERE / 'old_reviewed_sources' / n).read_bytes() for n in names}
    new = {n: v.decode() for n, v in old.items()}
    old_base = '/home/qian-qi/HeptaWspNativeHead196F64Recovery0b80V2'
    for n in ('common.py', 'launch.py'):
        new[n] = replace_once(new[n], old_base, BASE)
    new['common.py'] = replace_once(new['common.py'],
        "EVENT = 'wsp0b80-hia-read49-formal-bridge-v1'", "EVENT = '" + EVENT + "'")
    new['common.py'] = replace_once(new['common.py'],
        "        fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)\n"
        "        try:os.fsync(fd)\n        finally:os.close(fd)",
        "        for directory in (self.root,self.root.parent):\n"
        "            fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)\n"
        "            try:os.fsync(fd)\n            finally:os.close(fd)")
    for n in ('launch.py', 'mcp_bounded.py'):
        new[n] = replace_once(new[n], 'resource.RLIMIT_CPU,(10,12)', 'resource.RLIMIT_CPU,(10,25)')
        new[n] = replace_once(new[n], 'resource.RLIMIT_FSIZE,(2*1024*1024,)*2',
            'resource.RLIMIT_FSIZE,(2*1024*1024,64*1024*1024)')
        new[n] = replace_once(new[n], 'resource.RLIMIT_NOFILE,(128,128)', 'resource.RLIMIT_NOFILE,(512,512)')
    new['launch.py'] = replace_once(new['launch.py'],
        "    if p['status']!='FROZEN_FOR_ONE_REVIEWED_OPERATOR_EVENT':raise RuntimeError('protocol state')",
        "    if p['status']!='FROZEN_FOR_ONE_REVIEWED_OPERATOR_EVENT':raise RuntimeError('protocol state')\n"
        "    if p.get('execution_authorized') is not True or p.get('native_load_authorized') is not True:\n"
        "        raise RuntimeError('explicit reviewed execution and native-load authorization required')")
    new['launch.py'] = replace_once(new['launch.py'],
        "    finally:os.close(claim)\n    for name in ('common','mcp_bounded','native_stage','run_bridge'):",
        "    finally:os.close(claim)\n"
        "    rootfd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)\n"
        "    try:os.fsync(rootfd)\n    finally:os.close(rootfd)\n"
        "    for name in ('common','mcp_bounded','native_stage','run_bridge'):")
    for n in names:
        ast.parse(new[n], filename=n)
        (source / n).write_bytes(new[n].encode())
    assert (source / 'run_bridge.py').read_bytes() == old['run_bridge.py']
    assert (source / 'native_stage.py').read_bytes() == old['native_stage.py']
    diff = ''.join(''.join(difflib.unified_diff(old[n].decode().splitlines(True),
        new[n].splitlines(True), fromfile='old_reviewed_sources/' + n,
        tofile='source/' + n)) for n in names)
    (HERE / 'ORIGINAL_TO_X230_SOURCE.diff').write_text(diff)

    prior_receipt = json.loads((HERE / 'SOURCE_INPUTS_STAGE_RECEIPT.original.json').read_bytes())
    # The already recovered identity file covers each original 16 input bytes.
    recovered = json.loads((HERE / 'INPUT_RECOVERY_IDENTITY.json').read_bytes())
    inputs = [{'path': 'inputs/' + p.name, **pin(p.read_bytes())}
              for p in sorted((HERE / 'inputs').iterdir())]
    assert len(inputs) == 16 and sum(x['bytes'] for x in inputs) == 6886627
    old_members = {x['path']: x for x in prior_receipt['members']}
    assert prior_receipt['complete'] is True and prior_receipt['input_count'] == 16
    assert all(old_members[x['path']] == x for x in inputs)
    assert all(old_members[n] == {'path':n, **pin(old[n])} for n in names)
    assert recovered['all_16_equal_original_staged_bytes'] is True
    parent = (HERE / 'inputs/PARENT_THETA49.f64le').read_bytes()
    candidate = (HERE / 'inputs/CANDIDATE_THETA49.f64le').read_bytes()
    header = (HERE / 'inputs/IMMUTABLE_HEADER.bin').read_bytes()
    assert len(parent) == len(candidate) == 1568 and len(header) == 680
    indices = [i for i in range(196) if parent[8*i:8*i+8] != candidate[8*i:8*i+8]]
    assert indices == list(range(49, 98))
    payload = lambda b: b''.join(b[392*r:392*r+384] for r in range(4)) + b''.join(b[392*r+384:392*r+392] for r in range(4))
    pv, cv = header + payload(parent), header + payload(candidate)
    iv = header + payload(candidate)[:1536] + payload(parent)[1536:]
    assert len(pv) == len(cv) == len(iv) == 2248
    config = {'state_dir': BASE + '/controller-state',
              'controller_workspace_roots': [BASE], 'weight_workers': {},
              'hosts': {'fixture': {'ssh_target': 'never-connect.invalid',
                  'remote_state_dir': '/private/never-dispatched-audit-probe',
                  'platform': 'linux', 'execution_mode': 'operator'}}}
    config_pin = dump(HERE / 'runtime-config.DRAFT.json', config)
    source_pins = [{'path': n, **pin((source / n).read_bytes())} for n in names]
    build_dir = WORKSPACE / 'f64_x230_build_completed_v1'
    build_result = json.loads((build_dir / 'RESULT.json').read_bytes())
    terminal = json.loads((build_dir / 'TERMINAL.json').read_bytes())
    h_raw = json.loads((build_dir / 'H_STATUS_RAW.json').read_bytes())
    h_status = json.loads(h_raw['content'][0]['text'])
    assert build_result['complete'] and build_result['terminal_resource_pass']
    assert build_result['binary'] == RUNTIME and terminal['retained_binary'] == RUNTIME
    assert terminal['qualified'] and terminal['resource_pass']
    assert h_status['job_id'] == '1a29d1a1c58-d253-939e'
    assert h_status['state'] == 'succeeded' and h_status['exit_code'] == 0
    assert h_status['output_complete'] and h_status['output_durable'] and h_status['terminal_publication_confirmed']
    prerequisites = {n: pin((build_dir/n).read_bytes()) for n in
        ['RESULT.json','TERMINAL.json','H_STATUS_RAW.json','BINARY_FILE_INFO_RAW.json',
         'TEMPORARY_TARGET_RETIREMENT.json','TEMPORARY_TARGET_MANIFEST.json']}
    kernel = pin((HERE / 'inputs/stage.so').read_bytes())
    kernel['source_sha256'] = pin((HERE / 'inputs/HIA_SOURCE.hepta').read_bytes())['sha256']
    kernel['core_sha256'] = pin((HERE / 'inputs/HIA_CORE.json').read_bytes())['sha256']
    kernel['profile'] = 'hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1'
    native_build = json.loads((HERE/'inputs/HIA_BUILD.json').read_bytes())
    native_prior = json.loads((HERE/'inputs/HIA_PRIOR_RESULT.json').read_bytes())
    assert native_build['artifact_sha256'] == kernel['sha256']
    assert native_build['core_sha256'] == kernel['core_sha256']
    assert native_build['external_abi'].startswith('SysV AMD64')
    assert native_prior['artifact'] == {k:kernel[k] for k in ('bytes','sha256')}
    assert native_prior['passed'] is True and native_prior['functional_cases'] == 24
    assert native_prior['refusal_cases'] == 19 and native_prior['full_head_words_restored'] == 196
    seed = json.dumps({'event':EVENT, 'runtime':RUNTIME, 'parent':pin(parent),
        'candidate':pin(candidate), 'kernel':kernel},sort_keys=True,separators=(',',':')).encode()
    epoch = hashlib.sha256(seed).hexdigest()
    protocol = {
        'schema': 'hepta.wsp.hia-read49-x230-formal-bridge-protocol.v1',
        'status': 'DRAFT_FOR_PARENT_SOURCE_REVIEW',
        'execution_authorized': False, 'native_load_authorized': False,
        'event': EVENT, 'epoch': epoch, 'host': 'x230', 'root': ROOT,
        'state_root': BASE + '/controller-state', 'idempotency_key': KEY,
        'sources': source_pins, 'inputs': inputs,
        'runtime': RUNTIME, 'runtime_config': {'path': BASE+'/runtime-config.json', **config_pin},
        'native_kernel': kernel,
        'parent_theta': pin(parent), 'candidate_theta': pin(candidate),
        'parent_view': pin(pv), 'intermediate_view': pin(iv), 'candidate_view': pin(cv),
        'runtime_build': {'source_commit':'3c9ee04059f2e9b5f7258b9f1ed7fa6e80e8283d',
            'source_tree':'0239a5b8aacf88df4aad5a074962e19b7486b4a6',
            'source_closure_files':1137, 'source_closure_bytes':27382626,
            'all_features':True, 'opt_level':0, 'lto':False, 'codegen_units':1,
            'debug':0, 'strip':'symbols', 'new_binary_identity':True,
            'new_binary_tests_performed':0, 'new_binary_prior_execution_count':0,
            'original_build_job':'1a29d1a1c58-d253-939e', 'prerequisite_pins':prerequisites,
            'completion_commit':'d5d1be70d392f79390e473aef03c769ef788d034',
            'repository':'TrillionniumFoundation/hepta-runtime',
            'publication_path':'experiments/weight/read49_f64_x230_build_20261221_0b80/completion_v1'},
        'authority': {'basis':'explicit_reviewed_operator_event',
            'scope':'new private X230 stdio Runtime, exact pinned native stage, two synchronous borrowed-buffer calls, isolated files',
            'serialized_mathematical_receipt_is_execution_authority':False,
            'live_hia_permission_inferred':False, 'installed_runtime_config_modified':False,
            'new_private_controller_config':True, 'production_adoption_authorized':False},
        'numeric_scope': {'storage':'F64 exact raw words; no float arithmetic in bridge',
            'theta_layout':'four rows of 48 W2 words plus one bias',
            'changed_theta_indices':[49,97], 'changed_words':49, 'protected_words':147,
            'payload_W2':[0,1536], 'payload_b2':[1536,1568],
            'header_prefix_bytes':680, 'header_json_bytes':672, 'view_bytes':2248,
            'W2_patch_indices':[48,95], 'b2_patch_index':1,
            'immutable_header_event_and_epoch':'original lineage metadata retained verbatim; current transaction identity is in protocol/HEAD/receipts'},
        'calls': {'native_stage':2,'new_HIA_verify':0,'new_HIA_emit':0,'new_VM':0,
            'rea_inspect_model':2,'rea_read_model':4,'rea_model_session_open':1,
            'rea_model_session_query':1,'rea_model_session_read':2,
            'weight_artifact_patch':2,'weight_artifact_restore':2,
            'tool_calls':14,'request_response_RPCs':16,'initialized_notifications':1,
            'static_expected_parser_processes':11,'parser_count_is_source_expectation_not_observation':True,
            'new_model_forward':0,'new_Actor':0,'new_DP':0,'new_fit':0},
        'resource_contract': {
            'H_cpu_quota_percent':100,'H_memory_max_bytes':1610612736,'H_timeout_seconds':75,'nice':15,
            'controller_and_runtime_cpu_soft_hard':[10,25],
            'controller_and_runtime_AS_bytes':805306368,
            'controller_and_runtime_fsize_soft_hard_bytes':[2097152,67108864],
            'controller_and_runtime_nofile_soft_hard':[512,512],
            'fixed_runtime_parser_cpu_soft_hard':[25,25],
            'fixed_runtime_parser_AS_bytes':805306368,'fixed_runtime_parser_fsize_bytes':67108864,
            'fixed_runtime_parser_nofile':64,'fixed_runtime_parser_wall_seconds':30,
            'python_alarm_seconds':60,'one_affinity_cpu':True,
            'each_RPC_response_seconds':5,'MCP_stdout_total_bytes':2097152,
            'MCP_stderr_total_bytes':65536,'MCP_line_bytes':1048576,'MCP_request_bytes':16384,
            'python_writer_prewrite_total_bytes':4194304,'python_file_bytes':2097152,
            'terminal_python_plus_confirmed_runtime_artifacts_bytes':8388608,
            'terminal_total_accounted_CPU_seconds':24,
            'terminal_CPU_is_acceptance_not_aggregate_hard_cap':True,
            'terminal_8MiB_excludes_unenumerated_private_Runtime_snapshot_audit_metadata':True,
            'runtime_artifact_default_store_quota_bytes':8589934592,
            'no_claim_all_runtime_writes_have_8MiB_hard_cap':True},
        'acceptance': ['exact input/source/config/binary identity',
            'seven complete official tools/list contracts equal original frozen contracts',
            'actual forward HIA bytes are the only MCP replacement source',
            'native candidate byte-equal to prior evaluated candidate',
            'two immutable Rust F64 patches with complete-file CAS and exact old words',
            'two native calls return zero with input/canaries unchanged',
            'native inverse is computed from actual MCP candidate before generation1',
            'retained scientific quality rejection bound to parent/candidate/generation/epoch',
            'formal restore b2 then W2 full2248-byte parent equals native inverse view',
            'all196 words restored and immutable snapshot unchanged',
            'host generations0->1->2; source generation0 never modified',
            '14tools,16request-response RPCs plus initialized notification',
            'clean MCP close; no unknown outstanding mutation; exact sources/inputs/config unchanged',
            'post-output-fsync and post-stdout-flush resource acceptance plus durable H exit0'],
        'failure_policy': {'retry':False,'new_key_on_unknown':False,
            'restore_only_confirmed_artifacts_once_within_14_total_tool_calls':True,
            'unknown_mutation_never_replayed':True,
            'native_trap_or_SIGKILL_cleanup_not_guaranteed':True,
            'native_inverse_precomputed_while_generation_zero':True,
            'emergency_host_parent_recovery_never_counts_as_success':True},
        'claims_excluded': ['model quality improvement','NDU qualification','production adoption',
            'whole transaction written in HIA','live v8 borrowed-byte export','new formal proof',
            'prior odd-kernel proof qualifies this stage','all305 previously exposed are fresh validation',
            'same binary as missing old opt3 release','all dependency/shared-library bytes frozen']}
    protocol_pin = dump(HERE / 'PROTOCOL_DRAFT.json', protocol)
    request = {'host':'x230','executable':'/usr/bin/python3',
        'args':['-I','-B',ROOT+'/launch.py','FROZEN_PROTOCOL_SHA256_REPLACES_THIS_DRAFT','--reviewed-once'],
        'cwd':ROOT,'idempotency_key':KEY,'cpu_quota_percent':100,
        'memory_max_bytes':1610612736,'nice':15,'timeout_seconds':75}
    dump(HERE / 'PREPARED_LAUNCH_DRAFT.json', request)
    dump(HERE / 'STATIC_SOURCE_AND_LAYOUT_CHECK.json', {
        'science_executed':False,'module_imported':False,'native_loaded':False,
        'ast_parsed_sources':names,'original_run_bridge_byte_equal':True,
        'original_native_stage_byte_equal':True,'changed_sources':[n for n in names if old[n]!=new[n].encode()],
        'old_sources':{n:pin(old[n]) for n in names},'new_sources':source_pins,
        'all16_input_bytes_recovered':True,'input_total_bytes':sum(x['bytes'] for x in inputs),
        'changed_indices':indices,'protected_count':196-len(indices),'parent_view':pin(pv),
        'candidate_view':pin(cv),'intermediate_view':pin(iv),'protocol':protocol_pin,
        'new_build_saved_result_terminal_and_durable_status_passed':True,
        'preparation_operations':'hash, JSON, AST parse, exact byte comparison/permutation only'})
    print(json.dumps({'protocol':protocol_pin,'source_pins':source_pins,'event':EVENT,'root':ROOT},sort_keys=True))


if __name__ == '__main__':
    main()
