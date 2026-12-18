# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual stdio inspection/planning -> qualified HIA owner -> original episodes.

One predeclared software qualification on exposed old_00. No service deployment,
no candidate selection against fresh data, and no model-admission authority.
The existing MCP client, native planners, owner and Campaign are reused.
"""
from pathlib import Path
import argparse
import ast
import copy
import datetime
import hashlib
import json
import math
import os
import struct
import sys
import threading
import time
import traceback

from mcp_fixture_client import Mcp


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, value):
    raw = value if isinstance(value, bytes) else canonical(value)
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {'path':str(path), 'bytes':len(raw), 'sha256':sha(raw)}


def pin(path, expected_sha):
    path = Path(path)
    if path.is_symlink() or path.stat().st_nlink != 1:
        raise ValueError('PINNED_SINGLE_LINK_FILE_REQUIRED')
    raw = path.read_bytes()
    if sha(raw) != expected_sha:
        raise ValueError('FROZEN_INPUT_CHANGED:'+str(path))
    return raw


def verify_original(protocol):
    original = Path(protocol['original_provider_root'])
    raw = pin(original/'PROTOCOL_FROZEN.json', protocol['original_provider_protocol_sha256'])
    previous = json.loads(raw)
    for relative, identity in previous['files'].items():
        content = pin(original/relative, identity['sha256'])
        if len(content) != identity['bytes']:
            raise ValueError('ORIGINAL_PROVIDER_EXTENT')
    return original, previous


def alignment(provider, snapshot, replay, tolerance):
    import numpy as np
    from weight_runtime.fit53_storage import decode
    ctx, Actor, public, template, _laws, _confusion = provider.initialize()
    model = copy.deepcopy(template)
    model['network'] = decode(snapshot)
    actor = Actor(model)
    state = ctx.initial(public)
    records = []
    rows = replay['rows']
    if len(rows) != 7 or [row['source_row'] for row in rows] != list(range(7)):
        raise ValueError('SEVEN_PREDECLARED_CAUSAL_ROWS')
    for tick, row in enumerate(rows):
        if row['state']['tick'] != tick or set(row['state']) != set(state):
            raise ValueError('ORIGINAL_NATIVE_STATE_SHAPE')
        state_error = 0.0
        for key, value in state.items():
            if key in ('elapsed', 'charges', 'last_reliability'):
                if not math.isfinite(float(value)) or not math.isfinite(float(row['state'][key])):
                    raise ValueError('NONFINITE_NATIVE_ORIGINAL_STATE')
                state_error = max(state_error, abs(float(value)-float(row['state'][key])))
            elif value != row['state'][key]:
                raise ValueError('ORIGINAL_NATIVE_CAUSAL_STATE:'+key)
        mass, bank, public_features = actor.represent(public, state)
        inputs = np.r_[public_features, mass, bank]
        native_inputs = np.asarray(row['public_features']+row['mass']+row['bank'], dtype=np.float64)
        # The same original Actor expression, for cross-arithmetic alignment only.
        hidden = np.r_[np.tanh(actor.network['w1'] @ inputs + actor.network['b1']), 1.]
        output = actor.predict(public, state)
        mask = list(map(bool, ctx.legal(public, state)))
        native_hidden_array = np.asarray(row['hidden'],dtype=np.float64)
        native_q = np.asarray(row['network_scores'],dtype=np.float64)
        original_q = np.asarray(output['q'],dtype=np.float64)
        teacher_q = np.asarray(row['teacher_q'],dtype=np.float64)
        if (inputs.shape != (85,) or hidden.shape != (49,)
                or native_inputs.shape != (85,) or native_hidden_array.shape != (49,)
                or native_q.shape != (6,) or original_q.shape != (6,) or teacher_q.shape != (6,)
                or len(row['public_features']) != 43 or len(row['mass']) != 33 or len(row['bank']) != 9
                or row['legal'] != mask or row['hidden'][-1] != 1.0):
            raise ValueError('ORIGINAL_NATIVE_FEATURE_ORDER_OR_MASK')
        if (any(not np.isfinite(value).all() for value in
                (inputs,hidden,native_inputs,native_hidden_array,native_q,original_q,teacher_q))
                or not math.isfinite(float(output['belief']))
                or not math.isfinite(float(row['learned_belief']))):
            raise ValueError('NONFINITE_NATIVE_ORIGINAL_ALIGNMENT')
        native_hidden = struct.pack('<49d', *row['hidden'])
        if native_hidden.hex() != row['hidden_f64_le_hex'] or sha(native_hidden) != row['hidden_sha256']:
            raise ValueError('NATIVE_HIDDEN_BYTE_COMMITMENT')
        feature_error = float(np.max(np.abs(inputs-native_inputs)))
        hidden_error = float(np.max(np.abs(hidden-native_hidden_array)))
        q_error = float(np.max(np.abs(original_q-native_q)))
        belief_error = abs(output['belief']-row['learned_belief'])
        if max(state_error,feature_error,hidden_error,q_error,belief_error) > tolerance:
            raise ValueError('PREDECLARED_CROSS_ARITHMETIC_ALIGNMENT_BOUND')
        original_action = int(np.where(mask, output['q'], -np.inf).argmax())
        native_action = int(np.where(mask, row['network_scores'], -np.inf).argmax())
        if original_action != native_action:
            raise ValueError('PARENT_ACTION_CHANGED_ACROSS_ARITHMETIC')
        records.append({'tick':tick,'state_max_absolute_error':state_error,
            'feature85_max_absolute_error':feature_error,'hidden49_max_absolute_error':hidden_error,
            'q6_max_absolute_error':q_error,'belief_max_absolute_error':belief_error,
            'original_action':original_action,'native_action':native_action})
        if tick < 6:
            if ctx.due_request(public,state,1) is not None:
                raise ValueError('WAIT_PREFIX_HAS_UNEXPECTED_DUE_REQUEST')
            state = ctx.successor(public,state,1,None)
    if any(provider.COUNTERS.values()):
        raise ValueError('NO_EVALUATION_EPISODES_DURING_ALIGNMENT')
    return {'schema':'hepta.fit53.native-original-alignment.v1','rows':records,
        'original_Actor_predict_calls':7, 'original_Actor_represent_calls_for_alignment':7,
        'absolute_tolerance':tolerance,'exact_cross_arithmetic_claim':False,
        'public_mass_bank_dimensions':[43,33,9],'native_semantics':'fixed renewal endpoint own-table law',
        'first_passage_reset_or_general_NDU':False,'complete_evaluation_episodes':0}


def run(root, protocol, protocol_sha, output):
    original, previous = verify_original(protocol)
    sys.path.insert(0,str(original/'source'))
    from weight_runtime import fit53_complete_episode as provider
    from weight_runtime.fit53_storage import decode
    from weight_runtime.fit53_campaign import CohortCampaign
    from qualify_fit53 import FixedTape
    from native_plan_binding import inspected_snapshot, head_anchor, bind_head
    from binding_refusals import qualify as qualify_binding_refusals
    binary = Path(protocol['mcp_binary']['path'])
    pin(binary,protocol['mcp_binary']['sha256'])
    parent_path = original/'inputs/parent_f32.safetensors'
    expected_sha = protocol['baseline_sha256']
    config = write(output/'mcp-runtime-config.json',{
        'state_dir':str(output/'mcp-state'),'controller_workspace_roots':[str(original/'inputs')],
        'hosts':{'fixture':{'ssh_target':'unused-never-contacted',
            'remote_state_dir':str(output/'unused-host-state'),'allow_execute':False,'allow_write':False}}})
    mcp_calls, owner_calls, gate_calls, sessions = [],[],[],[]
    client, owned_reader = None,None
    authority = {'binary_sha256':protocol['mcp_binary']['sha256'],
                 'client_source_sha256':protocol['source_files']['mcp_fixture_client.py']['sha256']}
    def thread_count():
        return next(int(line.split(':',1)[1]) for line in Path('/proc/self/status').read_text().splitlines()
                    if line.startswith('Threads:'))
    def open_session(label):
        nonlocal client,owned_reader
        if client is not None or owned_reader is not None or thread_count()!=1:
            raise ValueError('SINGLE_OWNED_MCP_SESSION_ADMISSION')
        pin(binary,protocol['mcp_binary']['sha256'])
        before=set(threading.enumerate())
        client=Mcp(binary,Path(config['path']),output/('mcp-'+label+'.stderr'))
        created=set(threading.enumerate())-before
        if len(created)!=1:
            client.close()
            for thread in created:
                thread.join(timeout=3)
            client=None
            raise ValueError('EXACT_ORIGINAL_CLIENT_READER_OWNERSHIP')
        owned_reader=created.pop()
        sessions.append({'session':len(sessions)+1,'label':label,'owned_child_pid':client.p.pid,
            'owned_reader_ident':owned_reader.ident,'binary_sha256':authority['binary_sha256'],
            'client_source_sha256':authority['client_source_sha256'],'closed':False})
    def close_session():
        nonlocal client,owned_reader
        if client is None:
            return
        child,reader=client,owned_reader
        child.close()
        reader.join(timeout=3)
        if child.p.poll() is None or reader.is_alive():
            raise ValueError('OWNED_MCP_CHILD_OR_READER_NOT_TERMINAL')
        # A joined Python thread can precede its kernel task teardown briefly.
        # Wait only on the observed numeric-process condition, never relax it.
        deadline=time.monotonic()+1
        while thread_count()!=1 and time.monotonic()<deadline:
            time.sleep(.001)
        observed=thread_count()
        if observed!=1:
            raise ValueError('ORIGINAL_SINGLE_THREAD_PROFILE_NOT_RESTORED')
        pin(binary,protocol['mcp_binary']['sha256'])
        sessions[-1].update({'closed':True,'child_exit_code':child.p.returncode,
            'owned_reader_joined':True,'numeric_process_threads_after_close':observed,
            'binary_identity_rechecked_after_close':True})
        for stream in (child.p.stdin,child.p.stdout):
            stream.close()
        client,owned_reader=None,None
    def invoke(name, params, expect_error=False):
        if client is None:
            raise ValueError('NO_OWNED_MCP_SESSION')
        sequence = client.sequence+1
        actual_wire = json.dumps({'jsonrpc':'2.0','id':sequence,'method':'tools/call',
            'params':{'name':name,'arguments':params}},separators=(',',':'),allow_nan=False)+'\n'
        try:
            result = client.request('tools/call',{'name':name,'arguments':params})
        except RuntimeError as error:
            if not expect_error:
                raise
            # The reused client preserves JSON-RPC errors as a Python dict repr.
            # Only invalid-params is a schema refusal; EOF/timeouts still fail.
            try:
                refusal = ast.literal_eval(str(error))
            except (ValueError,SyntaxError):
                raise error
            if type(refusal) is not dict or refusal.get('code') != -32602:
                raise error
            result = {'isError':True,'jsonrpc_invalid_params':refusal}
        if client.sequence != sequence:
            raise ValueError('OWNED_STDIO_CALL_SEQUENCE')
        mcp_calls.append({'schema':'hepta.weight.owned-stdio-call.v1',
            'tool':name,'arguments':copy.deepcopy(params),'result':copy.deepcopy(result),
            'sequence':sequence,'owned_child_pid':client.p.pid,
            'session':sessions[-1]['session'],
            'binary_sha256':authority['binary_sha256'],'client_source_sha256':authority['client_source_sha256'],
            'request_wire':actual_wire,'request_wire_sha256':sha(actual_wire.encode()),
            'result_sha256':sha(canonical(result)),
            'matching_response_id_verified_by_original_client':True})
        if expect_error:
            if result.get('isError') is not True:
                raise ValueError('MCP_NEGATIVE_CALL_NOT_REFUSED:'+name)
            return result
        if result.get('isError'):
            raise ValueError('MCP_TOOL_ERROR:'+name+':'+str(result))
        return json.loads(result['content'][0]['text'])
    try:
        open_session('inspection-semantic')
        catalog = client.request('tools/list',{})
        required = protocol['required_tool_names']
        selected = {tool['name']:tool for tool in catalog['tools'] if tool['name'] in required}
        if catalog.get('nextCursor') is not None or sha(canonical(selected)) != protocol['selected_schemas_sha256']:
            raise ValueError('ACTUAL_TOOL_SCHEMAS_CHANGED')
        write(output/'ACTUAL_TOOL_SCHEMAS.json',selected)
        inspected = invoke('rea_inspect_model',{'path':str(parent_path),'collection':'tensors','limit':4,'hash':'full'})
        read_params = {'path':str(parent_path),'expected_version':inspected['source']['observed_version'],
            'expected_header_sha256':inspected['source']['header_sha256'],
            'expected_full_sha256':expected_sha,'offset':0,'length':protocol['baseline_bytes']}
        full = invoke('rea_read_model',read_params)
        snapshot = inspected_snapshot(inspected,full,expected_sha,protocol['baseline_bytes'])
        corrupted_read = dict(read_params,expected_full_sha256='0'*64)
        invoke('rea_read_model',corrupted_read,expect_error=True)
        template = json.loads(pin(original/'inputs/PHYSICAL_TEMPLATE.private.json',protocol['physical_template_sha256']))
        checkpoint = copy.deepcopy(template)
        checkpoint['network'] = decode(snapshot)
        checkpoint_text = canonical(checkpoint).decode()
        public_text = pin(original/'inputs/public-world.json',protocol['public_world_sha256']).decode()
        replay_request = {'profile':'hepta.joint-renewal.endpoint-replay.v1',
            'checkpoint_json':checkpoint_text,'expected_checkpoint_sha256':sha(checkpoint_text.encode()),
            'public_json':public_text,'expected_public_sha256':sha(public_text.encode()),
            'traces':[{'source_row':tick,'steps':[{'action':1,'completion':None} for _ in range(tick)]}
                      for tick in range(7)]}
        replay_text = canonical(replay_request).decode()
        replay_envelope = {'request_json':replay_text,'expected_request_sha256':sha(replay_text.encode()),
            'expected_core_source_sha256':protocol['semantic_core_source_sha256'],
            'expected_target_contract_sha256':protocol['semantic_target_contract_sha256']}
        replay = invoke('weight_semantic_replay',replay_envelope)
        if (replay['checkpoint_sha256'] != replay_request['expected_checkpoint_sha256']
                or replay['public_sha256'] != replay_request['expected_public_sha256']
                or replay['hidden_program_reexecuted'] is not True
                or replay['teacher_program_reexecuted'] is not True
                or replay['supplied_checkpoint_law_only'] is not True):
            raise ValueError('NATIVE_SEMANTIC_IDENTITY')
        write(output/'SEMANTIC_REQUEST.private.json',replay_envelope)
        write(output/'SEMANTIC_REPLAY.private.json',replay)
        close_session()
        aligned = alignment(provider,snapshot,replay,protocol['cross_arithmetic_absolute_tolerance'])
        alignment_ref = write(output/'ALIGNMENT.json',aligned)
        request = {'features':[row['hidden'] for row in replay['rows']],
            'targets':[[*row['teacher_q'][1:4],0.] for row in replay['rows']],
            'sample_weights':[[*map(float,row['legal'][1:4]),0.] for row in replay['rows']],
            'base_weights':head_anchor(snapshot),'lambda':protocol['ridge_lambda'],
            'max_update_l2_norm':protocol['global_radius']}
        invalid = dict(request,caller_hidden_teacher_override=True)
        open_session('planner')
        planner_catalog=client.request('tools/list',{})
        planner_schemas={tool['name']:tool for tool in planner_catalog['tools'] if tool['name'] in required}
        if (planner_catalog.get('nextCursor') is not None
                or sha(canonical(planner_schemas))!=protocol['selected_schemas_sha256']):
            raise ValueError('SECOND_SESSION_TOOL_SCHEMAS_CHANGED')
        invoke('weight_linear_ridge_plan',invalid,expect_error=True)
        plan = invoke('weight_linear_ridge_plan',request)
        close_session()
        write(output/'NATIVE_RIDGE_REQUEST.private.json',request)
        write(output/'NATIVE_RIDGE_PLAN.private.json',plan)
        planner_call = mcp_calls[-1]
        members,candidate,bound = bind_head(snapshot,expected_sha,request,plan,protocol['global_radius'],
                                          call_record=planner_call,authority=authority)
        refusals = qualify_binding_refusals(snapshot,expected_sha,request,plan,protocol['global_radius'],
                                           call_record=planner_call,authority=authority)
        write(output/'BINDING_REFUSALS.json',refusals)
        write(output/'CANDIDATE_FROZEN.safetensors',candidate)
        binding = {'schema':'hepta.fit53.agent-plan-hia-binding.v1',
            'protocol_sha256':protocol_sha,'mcp_binary_sha256':protocol['mcp_binary']['sha256'],
            'semantic_request_sha256':replay_envelope['expected_request_sha256'],
            'semantic_response_sha256':sha(canonical(replay)),
            'alignment_sha256':alignment_ref['sha256'],'exact_head_binding':bound,
            'statistical_admission':False,'production_eligible':False}
        binding_ref = write(output/'PLANNING_BINDING.json',binding)
        old_profile = json.loads(pin(original/'output/profile.json',protocol['original_evaluator_profile_sha256']))
        profile = copy.deepcopy(old_profile)
        owner_config = write(output/'owner-runtime-config.json',{
            'state_dir':str(output/'owner-state'),'controller_workspace_roots':[str(original/'inputs')],
            'hosts':{'fixture':{'ssh_target':'unused-never-contacted','remote_state_dir':str(output/'unused-owner-host'),
                'allow_execute':False,'allow_write':False}}})
        profile['owner']['config'] = owner_config['path']
        profile['owner']['config_sha256'] = owner_config['sha256']
        profile_ref = write(output/'evaluator-profile.json',profile)
        adapter = CohortCampaign(profile_ref['path'],profile_ref['sha256'],transcript=owner_calls)
        identity = {'code_sha256':profile['provider_source_sha256'],'tensor_map_sha256':profile['tensor_map_sha256'],
            'data_manifest_sha256':profile['fixture']['sha256'],'objective_sha256':sha(canonical(profile['objective'])),
            'dependency_manifest_sha256':profile_ref['sha256']}
        patch_request = {'op':'patch','params':{'request_id':binding_ref['sha256'],
            'path':str(parent_path),'expected_sha256':expected_sha,'identity':identity,
            'members':members,'maximum_update_l2_norm':protocol['global_radius'],
            'training':{'policy':'inference_only'}}}
        write(output/'PATCH_REQUEST.json',patch_request)
        def observe(result,_function,arguments):
            gate_calls.append({'arguments':list(arguments),'result':int(result)})
            if len(gate_calls)>1:
                raise ValueError('ONE_NATIVE_GATE_CALL')
            return result
        adapter.native_gate.function.errcheck = observe
        campaign_root = output/'campaign'
        adapter.create(campaign_root)
        if provider.COUNTERS['checkpoint_parses'] != 1 or provider.COUNTERS['episodes']:
            raise ValueError('CANDIDATE_FROZEN_BEFORE_EPISODE_EVALUATION')
        patch = adapter.owner_call(patch_request)
        write(output/'PATCH_RECEIPT.json',patch)
        if patch['hia_patch']['ffi_return_word'] != 0 or Path(patch['artifact_path']).read_bytes() != candidate:
            raise ValueError('HIA_COMPLETE_LOWERED_CANDIDATE_READBACK')
        tape = FixedTape()
        module,old_randbits = adapter.gate_module,adapter.gate_module.secrets.randbits
        try:
            module.secrets.randbits = tape.draw
            handoff = adapter.run(campaign_root,'actual-native-mcp-plan-v1',patch['artifact_id'])
        finally:
            module.secrets.randbits = old_randbits
        write(output/'CAMPAIGN_HANDOFF_RESULT.json',handoff)
        cleanup_reason = 'existing_adapter_automatically_restored_rejected_candidate'
        if handoff['native_gate_passed']:
            cleanup_reason = 'explicit_research_cleanup_after_conditional_arithmetic_pass'
            restore_key = sha(canonical({'schema':'hepta.fit53.agent-research-cleanup.v1',
                                         'binding':binding_ref['sha256'],'artifact_id':patch['artifact_id']}))
            restore = adapter.owner_call({'op':'restore','params':{'request_id':restore_key,'artifact_id':patch['artifact_id']}})
            _restored,restored_bytes = adapter.subject(restore['artifact_id'],restored=True)
            if restored_bytes != snapshot:
                raise ValueError('EXPLICIT_RESEARCH_CLEANUP_READBACK')
        if (handoff['statistical_admission_passed'] is not False or handoff['production_eligible'] is not False
                or handoff['conditional_statistical_gate_passed'] is not False):
            raise ValueError('NO_ADMISSION_FROM_EXPOSED_SOFTWARE_FIXTURE')
        restores = [json.loads(row['stdout'])['result'] for row in owner_calls if row['request']['op']=='restore']
        if (len(owner_calls)!=5 or len(restores)!=1 or len(gate_calls)!=1
                or restores[0]['hia_patch']['ffi_return_word']!=0
                or restores[0]['hia_patch']['identity']!=patch['hia_patch']['identity']
                or Path(restores[0]['artifact_path']).read_bytes()!=snapshot
                or parent_path.read_bytes()!=snapshot):
            raise ValueError('EXACT_ORIGINAL_OWNER_SAME_KERNEL_RESTORATION')
        if (tape.position!=128 or provider.COUNTERS['pairs']!=128
                or provider.COUNTERS['episodes']!=256 or provider.COUNTERS['checkpoint_parses']!=257
                or provider.COUNTERS['latent_tapes']!=128 or provider.COUNTERS['forwards']>1792):
            raise ValueError('FROZEN_COMPLETE_EPISODE_BUDGET')
        receipt = json.loads((campaign_root/'slots/0001/receipt.json').read_bytes())
        if receipt['status']!='completed' or sorted(p.name for p in (campaign_root/'slots').iterdir())!=['0001']:
            raise ValueError('ONE_COMPLETE_ORIGINAL_CAMPAIGN_SLOT')
        provider.verify_inputs()
        provider.verify_numeric()
        verify_original(protocol)
        pin(binary,protocol['mcp_binary']['sha256'])
        if (len(mcp_calls)!=6 or len(sessions)!=2
                or any(not row['closed'] or not row.get('owned_reader_joined')
                       or row.get('numeric_process_threads_after_close')!=1 for row in sessions)):
            raise ValueError('TWO_COMPLETE_OWNED_STDIO_LIFECYCLES')
        changed_actions=sum(a['action']!=b['action'] for row in provider.TRACES
            for a,b in zip(row['baseline']['steps'],row['candidate']['steps']))
        result = {'schema':'hepta.fit53.actual-mcp-hia-agent-chain.v1','passed':True,
            'software_interface_qualification':True,'protocol_sha256':protocol_sha,
            'native_mcp_tool_calls':len(mcp_calls),'mcp_negative_refusals':2,
            'separate_mcp_sessions':len(sessions),'all_owned_readers_joined_before_numeric_phases':True,
            'binding_negative_refusals':len(refusals),'native_semantic_rows':7,
            'original_alignment_predict_calls':7,'native_gradient_steps':0,
            'changed_words':bound['edits'],'model_tensors_consumed':4,'model_words_consumed':4324,
            'candidate_sha256':bound['candidate_sha256'],'owner_calls':len(owner_calls),
            'gate_calls':gate_calls,'provider_counters':provider.COUNTERS,
            'original_campaign_slots':1,'paired_observed_mean_gain':receipt['observed_mean_gain'],
            'paired_quantized_mean_gain':receipt['quantized_mean_gain'],'native_gate_passed':handoff['native_gate_passed'],
            'restoration_reason':cleanup_reason,'exact_complete_parent_restored':True,
            'same_HIA_kernel_apply_restore':True,'paired_common_prefix_action_differences':changed_actions,
            'new_scientific_entropy':0,'statistical_admission_passed':False,'production_eligible':False,
            'external_service_deployed':False,'qualified_owner_modified':False,'full_dev_release_gates':False,
            'scope':'Actual existing MCP inspection, native endpoint semantic replay and native ridge; strict full-checkpoint F32 head binding; qualified HIA owner; original complete T6 paired episodes and exact restoration. Exposed old_00 software qualification, not a fresh model-quality or full-NDU claim.'}
        return result
    finally:
        try:
            close_session()
        finally:
            write(output/'MCP_SESSIONS.json',sessions)
            write(output/'MCP_CALLS.private.json',mcp_calls)
            write(output/'OWNER_CALLS.private.json',owner_calls)
            write(output/'NATIVE_GATE_CALLS.json',gate_calls)
            write(output/'EPISODE_TRACES.private.json',provider.TRACES)
            write(output/'PROVIDER_COUNTERS.json',provider.COUNTERS)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--root',required=True)
    parser.add_argument('--protocol-sha256',required=True)
    args=parser.parse_args()
    os.umask(0o077)
    os.sched_setaffinity(0,{47})
    root=Path(args.root).resolve(strict=True)
    protocol=json.loads(pin(root/'PROTOCOL_FROZEN.json',args.protocol_sha256))
    if str(root)!=protocol['fixed_root']:
        raise ValueError('FIXED_AGENT_CHAIN_ROOT')
    for name,identity in protocol['source_files'].items():
        content=pin(root/name,identity['sha256'])
        if len(content)!=identity['bytes']:
            raise ValueError('AGENT_CHAIN_SOURCE_EXTENT')
    write(root/'RUN_CLAIM.json',{'protocol_sha256':args.protocol_sha256,
        'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'automatic_retry':False})
    output=root/'output'
    output.mkdir(mode=0o700,exist_ok=False)
    started=time.monotonic()
    try:
        result=run(root,protocol,args.protocol_sha256,output)
    except BaseException as error:
        result={'schema':'hepta.fit53.actual-mcp-hia-agent-chain.v1','passed':False,
            'error':str(error),'traceback':traceback.format_exc(),'protocol_sha256':args.protocol_sha256,
            'automatic_retry':False,'statistical_admission_passed':False,'production_eligible':False}
    result['wall_seconds']=time.monotonic()-started
    write(output/'RESULT.json',result)
    print(json.dumps(result,sort_keys=True),flush=True)
    return 0 if result['passed'] else 1


if __name__=='__main__':
    raise SystemExit(main())
