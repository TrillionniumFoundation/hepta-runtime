#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check retained bridge receipts and bytes only; no native/model execution."""
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import struct


BASE = Path('/workspace/scratch/4f65de059a71/native_owner_bridge')
ROOT = BASE / 'remote_evidence'
WORK = ROOT / 'execution/worker'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def serde(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def main():
    archive = BASE / 'REMOTE_EXECUTION_EVIDENCE.zip'
    assert sha(archive.read_bytes()) == 'c216a52b6a55b7b7b34dadbcaf3271ac1856dc826162d4d87146e629ed9a751b'
    manifest = load(ROOT / 'REMOTE_ARCHIVE_MANIFEST.json')
    assert len(manifest['files']) == 83
    assert len({x['path'] for x in manifest['files']}) == 83
    for item in manifest['files']:
        raw = (ROOT / item['path']).read_bytes()
        assert len(raw) == item['bytes'] and sha(raw) == item['sha256']
    frozen = BASE / 'frozen'
    protocol = load(frozen / 'PROTOCOL_FROZEN.json')
    protocol_sha = sha((frozen / 'PROTOCOL_FROZEN.json').read_bytes())
    assert protocol_sha == 'b5cd3f3b6f5d9ac29211fed66ba3eff78eaa205d6c98583db5dd0245b7108066'
    for item in protocol['files']:
        local, remote = (frozen/item['path']).read_bytes(), (ROOT/'frozen'/item['path']).read_bytes()
        assert local == remote and sha(remote) == item['sha256'] and len(remote) == item['bytes']
    for name in ['PROTOCOL_FROZEN.json', 'INDEPENDENT_REVIEW.json']:
        assert (frozen/name).read_bytes() == (ROOT/'frozen'/name).read_bytes()
    launch = load(ROOT/'execution/LAUNCH_RESULT.json')
    result = load(WORK/'RESULT.json')
    once = load(ROOT/'execution/ONCE_CLAIM.json')
    assert launch['passed'] and launch['worker_exit_code'] == 0 and result['status'] == 'PASS'
    assert not launch['group_wall_timeout_kill'] and not launch['remaining_group_at_worker_exit']
    assert launch['retry_count'] == 0 and launch['fork_count'] == 1
    for record in [launch, once, result]:
        assert record['execution_key'] == protocol['execution_key']
    for record in [launch, once]:
        assert record['protocol_sha256'] == protocol_sha
        assert record['review_sha256'] == sha((frozen/'INDEPENDENT_REVIEW.json').read_bytes())
    assert launch['worker_result_sha256'] == sha((WORK/'RESULT.json').read_bytes())
    native_raw = (WORK/'PLANNER_OUTPUT.bin').read_bytes()
    assert native_raw == (frozen/'inputs/PLANNER_EXPECTED_OUTPUT.bin').read_bytes()
    native_receipt = load(WORK/'PLANNER_RECEIPT.json')
    assert native_receipt == result['planner_receipt']
    assert native_receipt['output_sha256'] == sha(native_raw) and native_receipt['return_word'] == 0
    assert native_receipt['search_steps'] == struct.unpack_from('<Q', native_raw, 232)[0] == 384
    assert native_receipt['coordinates'] == 4 and native_receipt['clipped'] == 4
    assert all(native_receipt[x] for x in ['canaries_unchanged','controls_unchanged','input_and_header_unchanged','full_expected_bytes_equal'])
    assert len(set(native_receipt['fenv_hex'])) == 1
    rows = load(frozen/'inputs/PLAN_ROWS.json')
    patch = load(WORK/'ACTUAL_PATCH_REQUEST.json')
    assert patch == load(frozen/'inputs/PATCH_EXPECTED.json')
    edits = {(m['tensor_name'],e['index']):e for m in patch['members'] for e in m['edits']}
    for i,row in enumerate(rows):
        fields = struct.unpack_from('<12Q', native_raw, 3008+96*i)
        assert fields[0] == i and fields[1] == row['parent_word']
        edit = edits[(row['tensor_name'],row['index'])]
        assert edit['expected_hex'] == struct.pack('<I',fields[1]).hex()
        assert edit['replacement_hex'] == struct.pack('<I',fields[5]).hex()
    parent = (frozen/'inputs/PARENT.safetensors').read_bytes()
    candidate = (WORK/'CANDIDATE_ACTUAL.safetensors').read_bytes()
    restored = (WORK/'RESTORED_ACTUAL.safetensors').read_bytes()
    assert candidate == (frozen/'inputs/CANDIDATE_EXPECTED.safetensors').read_bytes()
    assert restored == parent and len(parent) == 152
    ids = [result['candidate_artifact_id'], result['restored_artifact_id']]
    assert ids[0] != ids[1]
    state = ROOT/'execution/state'
    assert sorted(p.name for p in (state/'weight-artifacts-v1').iterdir() if p.is_dir()) == sorted(ids)
    owner_manifests = [load(state/'weight-artifacts-v1'/aid/'manifest.json') for aid in ids]
    assert owner_manifests[0]['request'] == patch
    restore_request = load(WORK/'ACTUAL_RESTORE_REQUEST.json')
    assert restore_request == {'request_id':protocol['restore_request_id'],'artifact_id':ids[0]}
    inverse = json.loads(json.dumps(patch))
    inverse['request_id'] = protocol['restore_request_id']
    inverse['path'] = str(Path(protocol['remote_root'])/'execution/state/weight-artifacts-v1'/ids[0]/'model.safetensors')
    inverse['expected_sha256'] = sha(candidate)
    for member in inverse['members']:
        for edit in member['edits']:
            edit['expected_hex'],edit['replacement_hex'] = edit['replacement_hex'],edit['expected_hex']
    assert owner_manifests[1]['request'] == inverse
    identity = load(frozen/'installation/patch.profile.json')
    identity = {k:identity[k] for k in ['abi','kernel_sha256','hia_source_sha256','compiler_closure_sha256','lower_f32_word','upper_f32_word']}
    identity['profile_sha256'] = sha((frozen/'installation/patch.profile.json').read_bytes())
    complete = [load(WORK/'CANDIDATE_COMPLETE.json'),load(WORK/'RESTORED_COMPLETE.json')]
    receipts = [load(WORK/'PATCH_RECEIPT.json'),load(WORK/'RESTORE_RECEIPT.json')]
    checkpoints = [(parent,candidate),(candidate,parent)]
    packed_bindings = []
    source_root = BASE/'repo'
    implementation = sha(b''.join((source_root/'src/mcp'/p).read_bytes() for p in
        ['weight_artifact_cohort.rs','weight_artifact.rs','weight_tensor.rs','weight_norm.rs','weight_artifact_hia_patch.rs']))
    for i,(saved,(source,target),subject,receipt) in enumerate(zip(owner_manifests,checkpoints,complete,receipts)):
        aid = ids[i]
        artifact = state/'weight-artifacts-v1'/aid
        assert (artifact/'model.safetensors').read_bytes() == target
        unsigned = dict(saved); del unsigned['artifact_id']
        assert aid == 'wc1_'+sha(serde(unsigned))
        assert saved['source_size_bytes'] == len(source) and saved['target_sha256'] == sha(target)
        assert saved['request']['expected_sha256'] == sha(source)
        assert saved['changed_bytes'] == sum(a!=b for a,b in zip(source,target)) == 4
        copied = bytearray(source)
        records,snapshot,output = bytearray(),bytearray(),bytearray()
        ordered=[]
        for tensor in saved['patches']:
            begin=tensor['tensor_file_offset']; end=begin+tensor['tensor_byte_length']
            for edit in tensor['changes']:
                ordered.append((edit['file_offset'],begin,end,edit))
        for offset,begin,end,edit in sorted(ordered):
            before,after = bytes.fromhex(edit['expected_hex']),bytes.fromhex(edit['replacement_hex'])
            assert source[offset:offset+4] == before and target[offset:offset+4] == after
            copied[offset:offset+4] = after
            snapshot.extend(before); output.extend(after)
            records.extend(struct.pack('<4Q',begin,end,edit['index'],offset)+before+after)
        assert bytes(copied) == target
        kernel = saved['hia_patch']
        assert kernel == receipt['hia_patch'] and kernel['identity'] == identity
        assert kernel['batch_records'] == 4 and kernel['ffi_return_word'] == 0
        assert kernel['record_bytes_sha256'] == sha(records)
        assert kernel['snapshot_sha256'] == sha(snapshot) and kernel['output_sha256'] == sha(output)
        packed_bindings.append({'direction':['forward','inverse'][i], 'record_bytes':len(records),
            'record_sha256':sha(records),'snapshot_sha256':sha(snapshot),'output_sha256':sha(output)})
        assert Fraction(int(saved['global_budget']['squared_update_units_hex'],16),2**298) == 1
        assert all(Fraction(int(b['squared_update_units_hex'],16),2**298) == Fraction(1,2) for b in saved['member_budgets'])
        assert subject['subject']['artifact_id'] == aid and subject['subject']['identity'] == patch['identity']
        assert subject['subject']['source_sha256'] == subject['reconstructed_source_sha256'] == sha(source)
        assert subject['subject']['target_sha256'] == sha(target)
        assert all(subject[k] is False for k in ['behavior_evaluated','scope_admitted','production_eligible'])
        expected_members=[]
        for tensor,member in zip(saved['patches'],saved['request']['members']):
            name=tensor['tensor_name']; shape=['2'] if name=='bias' else ['2','2']
            expected_members.append({'tensor_name':name,'dtype':'F32','shape_decimal':shape,
                'tensor_file_offset':tensor['tensor_file_offset'],'tensor_byte_length':tensor['tensor_byte_length'],
                'source_size_bytes':152,'maximum_update_l2_norm':.75,
                'requested_indices':[e['index'] for e in member['edits']],
                'verified_elements':[{'index':e['index'],'file_offset':e['file_offset']} for e in tensor['changes']]})
        assert subject['members'] == expected_members
        commitment={'schema':'hepta.weight.complete-member-manifest.v1','request_members':saved['request']['members'],'saved_patches':saved['patches']}
        assert subject['complete_member_manifest_sha256'] == sha(serde(commitment))
        journal=state/'weight-cohort-journal-v1'/saved['request']['request_id']
        intent,outcome=load(journal/'intent.json'),load(journal/'outcome.json')
        assert intent['artifact_id']==aid and intent['manifest_sha256']==sha((artifact/'manifest.json').read_bytes())
        assert outcome['intent']==intent and outcome['all_members_verified'] and outcome['target_sha256']==sha(target)
        roots = [str(Path(protocol['remote_root'])/('frozen/inputs' if i==0 else 'execution/state/weight-artifacts-v1'))]
        owner_binding={'request':saved['request'],'roots':roots,'state':str(Path(protocol['remote_root'])/'execution/state'),
            'implementation':implementation,'parent':saved['parent_artifact_id'],'restored_sha':saved['restored_source_sha256'],'hia_patch':saved['hia_patch']}
        assert intent['request_digest']==sha(serde(owner_binding))
        assert receipt['source_sha256']==sha(source) and receipt['sha256']==sha(target)
        assert all(receipt[k] is False for k in ['source_modified','incumbent_pointer_modified','production_eligible','behavior_evaluated','reused'])
    assert complete[0]['subject']['restoration_of'] is None
    assert complete[1]['subject']['restoration_of']==ids[0] and complete[1]['subject']['restored_source_sha256']==sha(parent)
    binding=load(WORK/'BRIDGE_CAUSAL_BINDING.json')
    assert binding['planner_input_sha256']==sha((frozen/'inputs/PLANNER_INPUT.bin').read_bytes())
    assert binding['planner_output_sha256']==sha(native_raw)
    assert binding['actual_patch_request_sha256']==sha((WORK/'ACTUAL_PATCH_REQUEST.json').read_bytes())
    assert binding['candidate_artifact_id']==ids[0] and binding['candidate_sha256']==sha(candidate)
    assert binding['owner_manifest_sha256']==sha((state/'weight-artifacts-v1'/ids[0]/'manifest.json').read_bytes())
    assert binding['native_patch_record_bytes_sha256']==packed_bindings[0]['record_sha256']
    assert binding['complete_member_manifest_sha256']==complete[0]['complete_member_manifest_sha256']
    rpc_pairs=[('weight_cohort_patch',patch,receipts[0]),('weight_cohort_complete_subject',{'artifact_id':ids[0]},complete[0]),
        ('weight_cohort_restore',restore_request,receipts[1]),('weight_cohort_complete_subject',{'artifact_id':ids[1]},complete[1])]
    for ordinal,(name,args,value) in enumerate(rpc_pairs,3):
        request=load(WORK/f'RPC_{ordinal:02d}.request.json'); response=load(WORK/f'RPC_{ordinal:02d}.response.json')
        assert request=={'method':'tools/call','params':{'name':name,'arguments':args}}
        assert response.get('isError') is False and json.loads(response['content'][0]['text'])==value
    quality=load(WORK/'QUALITY_DECISION.json')
    assert quality==result['quality'] and quality['utilities']=={'baseline':[1,1],'candidate':[0,0]}
    assert quality['candidate_sha256']==sha(candidate) and quality['candidate_artifact_id']==ids[0]
    assert quality['accepted'] is False and quality['exact_mean_gain']=='-1' and quality['decision']=='reject_and_restore'
    assert result['restored_utilities']==[1,1] and result['synthetic_counters']=={'episodes':6,'forwards':10,'checkpoint_parses':6}
    assert result['hia_kernel_calls_total']==3 and result['descriptor_parser_workers_success_path_source_derived']==8
    assert result['scientific_model_calls']==result['scientific_model_candidates']==result['training_calls']==0
    eof=load(WORK/'EOF_RESULT.json')
    assert eof==result['normal_EOF'] and eof['graceful_exit'] and eof['process_returncode']==0 and not eof['signal_fallback_used']
    binary=load(WORK/'EXECUTED_BINARY.json')
    assert binary['sha256']==protocol['runtime_binary_sha256'] and binary['bytes']==122724544 and binary['link_count']==1 and binary['mode']=='0o500'
    assert len(manifest['excluded'])==1 and manifest['excluded'][0]['sha256']==binary['sha256']
    assert manifest['excluded'][0]['path']=='execution/worker/hepta-runtime-executed'
    report={'status':'PASS','review_kind':'Independent read-only postexecution verification',
        'execution_key':protocol['execution_key'],'protocol_sha256':protocol_sha,
        'worker_result_sha256':sha((WORK/'RESULT.json').read_bytes()),
        'archive_sha256':sha(archive.read_bytes()),'archive_files_rehashed':83,'frozen_files_unchanged':25,
        'native_output_bytes_compared':101312,'native_search_steps':384,
        'planner_to_actual_request_to_manifest_chain_verified':True,
        'actual_owner_request_digests_and_artifact_ids_recomputed':2,
        'packed_native_record_bindings':packed_bindings,
        'whole_parent_candidate_restore_storage_verified':True,'complete_member_manifests_verified':2,
        'actual_rpc_tool_calls_verified':4,'exact_inverse_request_verified':True,
        'parent_sha256':sha(parent),'candidate_sha256':sha(candidate),'restored_sha256':sha(restored),
        'synthetic_quality_observed':quality['utilities'],'synthetic_restored_utility':[1,1],
        'synthetic_quality_independently_reexecuted':False,'actual_synthetic_forwards':10,
        'actual_synthetic_episodes':6,'actual_provider_checkpoint_parses':6,
        'HIA_kernel_calls_from_retained_receipts':3,'descriptor_parser_workers_source_derived_success_path':8,
        'descriptor_parser_spawns_directly_instrumented':False,
        'full_32B_FENV_equal_in_this_single_planner_observation':True,'normal_EOF':True,
        'observed_wall_seconds':launch['wall_seconds'],'observed_wait4_cpu_seconds':launch['wait4_cpu_seconds'],
        'observed_wait4_peak_rss_kib':launch['wait4_max_rss_kib'],
        'existing_runtime_binary_excluded_from_archive':manifest['excluded'][0],
        'reviewer_native_calls':0,'reviewer_provider_calls':0,'reviewer_model_calls':0,'reviewer_builds':0,
        'scope':'One synthetic candidate and exact restore functionality. No actual Hepta Neuron quality, independent R4, statistical admission, fault-time exactly-once recovery or production claim.'}
    dest=Path(__file__).with_name('INDEPENDENT_EXECUTION_REVIEW.json')
    with dest.open('x') as stream:
        json.dump(report,stream,sort_keys=True,indent=2);stream.write('\n')
    print(json.dumps({'path':str(dest),'bytes':dest.stat().st_size,'sha256':sha(dest.read_bytes()),'status':'PASS'}))


if __name__ == '__main__':
    main()
