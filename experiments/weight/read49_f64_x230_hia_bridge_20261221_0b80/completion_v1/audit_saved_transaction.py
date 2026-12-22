"""Independent byte/record audit only. No model, native load, MCP or scientific replay."""
from pathlib import Path
from collections import Counter
import hashlib
import json
import struct
import time

ROOT = Path(__file__).resolve().parent
PREP = ROOT.parent / 'f64_read49_x230_bridge_preparation_v1'
OUT = ROOT / 'output'

def sha(b):
    return hashlib.sha256(b).hexdigest()

def read(name):
    return (OUT / name).read_bytes()

def load(name):
    return json.loads(read(name))

def tool_body(obj):
    assert not obj.get('isError', False)
    return json.loads(next(x['text'] for x in obj['content'] if x['type'] == 'text'))

def words(raw):
    assert len(raw) % 8 == 0
    return [raw[i:i + 8] for i in range(0, len(raw), 8)]

def view(theta, header):
    rows = [theta[i * 392:(i + 1) * 392] for i in range(4)]
    return header + b''.join(r[:384] for r in rows) + b''.join(r[384:] for r in rows)

def main():
    cpu0, wall0 = time.process_time(), time.monotonic()
    plan = json.loads((ROOT / 'DIRECT_READ_PLAN.json').read_text())
    assert len(plan) == 45 and sum(x['bytes'] for x in plan) == 830696
    for pin in plan:
        raw = (ROOT / pin['local']).read_bytes()
        assert len(raw) == pin['bytes'] and sha(raw) == pin['sha256']
    protocol_raw = (ROOT / 'PROTOCOL_FROZEN.json').read_bytes()
    assert sha(protocol_raw) == '4c4b15e40d258f8d715d4fbaddfae65aca1c0e6dfc0bcfebe25f76646e9333b1'
    protocol = json.loads(protocol_raw)
    result = load('RESULT.json')
    terminal = json.loads((ROOT / 'H_STDOUT.txt').read_text())
    status = tool_body(json.loads((ROOT / 'H_STATUS_RAW.json').read_text()))
    assert status['job_id'] == '1a29d461ee1-d253-9761'
    assert status['state'] == 'succeeded' and status['exit_code'] == 0
    for key in ('output_complete', 'output_durable', 'terminal_publication_confirmed'):
        assert status[key] is True
    assert status['log_bytes']['stdout'] == {'seen': 595, 'stored': 595}
    assert status['log_bytes']['stderr'] == {'seen': 0, 'stored': 0}
    assert terminal['completed'] and terminal['resource_pass'] and terminal['post_artifact_fsync']
    assert terminal['output_manifest']['sha256'] == sha(read('OUTPUT_MANIFEST.json'))
    assert terminal['python_output_bytes'] == sum(x['bytes'] for x in plan if x['local'].startswith('output/'))
    assert terminal['confirmed_runtime_artifact_bytes'] == 21832
    assert result['passed'] and result['epoch'] == protocol['epoch']

    parent = (PREP / 'inputs/PARENT_THETA49.f64le').read_bytes()
    candidate = (PREP / 'inputs/CANDIDATE_THETA49.f64le').read_bytes()
    forward, inverse = read('NATIVE_forward_OUTPUT.f64le'), read('NATIVE_inverse_OUTPUT.f64le')
    assert len(parent) == len(candidate) == len(forward) == len(inverse) == 1568
    assert forward == candidate and inverse == parent
    pw, cw = words(parent), words(candidate)
    changed = [i for i, (a, b) in enumerate(zip(pw, cw)) if a != b]
    assert changed == list(range(49, 98))
    assert all((int.from_bytes(w, 'little') >> 52) & 2047 != 2047 for w in pw + cw)
    native_rows = []
    for label, source, target, attempt in (('forward', parent, candidate, 1), ('inverse', candidate, parent, 2)):
        raw = read('NATIVE_' + label + '_INPUT.bin')
        assert len(raw) == 4376 and raw[:8] == b'HPWORD49'
        assert struct.unpack('<7Q', raw[8:64]) == (1, 196, 49, 64, 0, 0, 0)
        assert raw[64:1632] == source and raw[1632:3200] == source
        triples = list(struct.iter_unpack('<QQQ', raw[3200:]))
        assert len(triples) == 49 and [x[0] for x in triples] == changed
        for index, old, new in triples:
            assert old.to_bytes(8, 'little') == source[index * 8:index * 8 + 8]
            assert new.to_bytes(8, 'little') == target[index * 8:index * 8 + 8]
        receipt = load('NATIVE_' + label + '_RECEIPT.json')
        assert receipt['return_u64'] == receipt['high_word'] == 0
        assert receipt['canaries_unchanged'] and receipt['input_unchanged']
        assert receipt['attempt_number'] == attempt and receipt['output']['sha256'] == sha(target)
        native_rows.append(receipt)

    header = read('generation-0.safetensors')[:680]
    assert int.from_bytes(header[:8], 'little') == 672
    assert sha(header) == '338af743fa951cb301c47e90a028ae9fc760c8ff0fc3f082841a2f37f48f4bce'
    hd = json.loads(header[8:])
    assert hd['network.w2'] == {'dtype': 'F64', 'shape': [4, 48], 'data_offsets': [0, 1536]}
    assert hd['network.b2'] == {'dtype': 'F64', 'shape': [4], 'data_offsets': [1536, 1568]}
    parent_view, candidate_view = view(parent, header), view(forward, header)
    assert len(parent_view) == len(candidate_view) == 2248
    for name in ('generation-0.safetensors', 'generation-2.safetensors', 'MCP_RESTORED_PARENT.safetensors'):
        assert read(name) == parent_view
    for name in ('generation-1.safetensors', 'MCP_CANDIDATE.safetensors'):
        assert read(name) == candidate_view
    intermediate = candidate_view[:2216] + parent_view[2216:]
    assert read('MCP_AFTER_W2.safetensors') == read('MCP_RESTORED_INTERMEDIATE.safetensors') == intermediate
    assert sum(a != b for a, b in zip(parent_view, candidate_view)) == 354

    transcript = [json.loads(line) for line in read('MCP_TRANSCRIPT.jsonl').splitlines()]
    assert len(transcript) == 33
    requests = [row['value'] for row in transcript if row['side'] == 'request' and 'id' in row['value']]
    notifications = [row['value'] for row in transcript if row['side'] == 'request' and 'id' not in row['value']]
    responses = [row['value'] for row in transcript if row['side'] == 'response']
    assert [r['id'] for r in requests] == [r['id'] for r in responses] == list(range(1, 17))
    assert len(notifications) == 1 and notifications[0]['method'] == 'notifications/initialized'
    assert all('error' not in r and not r['result'].get('isError', False) for r in responses)
    assert requests[0]['method'] == 'initialize' and requests[1]['method'] == 'tools/list'
    calls = requests[2:]
    assert len(calls) == 14 and all(r['method'] == 'tools/call' for r in calls)
    counts = Counter(r['params']['name'] for r in calls)
    assert dict(counts) == result['tool_requests']
    assert read('ACTUAL_TOOL_CONTRACTS.json') == (PREP / 'inputs/EXPECTED_TOOL_CONTRACTS.json').read_bytes()
    replies = {r['id']: tool_body(r['result']) for r in responses[2:]}
    official_mapping = {3: 'PARENT_INSPECT.json', 4: 'PARENT_network_w2_READ.json', 5: 'PARENT_network_b2_READ.json',
        6: 'SESSION_OPEN.json', 7: 'SESSION_QUERY.json', 8: 'SESSION_BEFORE.json', 9: 'PATCH_0.json',
        10: 'PATCH_1.json', 11: 'CANDIDATE_INSPECT.json', 12: 'CANDIDATE_network_w2_READ.json',
        13: 'CANDIDATE_network_b2_READ.json', 14: 'SESSION_AFTER.json', 15: 'RESTORE_1.json', 16: 'RESTORE_0.json'}
    for i, name in official_mapping.items():
        assert replies[i] == load(name)
    for i, expected in ((8, parent_view), (14, parent_view)):
        assert bytes.fromhex(replies[i]['bytes_hex']) == expected
    for i, expected, offset, size in ((4, parent_view, 680, 1536), (5, parent_view, 2216, 32),
                                     (12, candidate_view, 680, 1536), (13, candidate_view, 2216, 32)):
        q = replies[i]
        assert q['result']['tensor']['dtype'] == 'F64' and q['result']['tensor']['storage_length_verified']
        assert bytes.fromhex(q['result']['bytes_hex']) == expected[offset:offset + size]
        assert q['source']['full_sha256'] == sha(expected)

    patch_calls = [r for r in calls if r['params']['name'] == 'weight_artifact_patch']
    assert [r['params']['arguments']['tensor_name'] for r in patch_calls] == ['network.w2', 'network.b2']
    for ordinal, call in enumerate(patch_calls):
        binding = load('PATCH_' + str(ordinal) + '_BINDING.json')
        args = call['params']['arguments']
        assert binding['request'] == args and binding['replacement_source'] == 'NATIVE_forward_OUTPUT.f64le'
        assert binding['native_output_sha256'] == sha(forward) and binding['generation'] == 0
        assert binding['epoch'] == protocol['epoch'] and binding['parent_theta_sha256'] == sha(parent)
        assert binding['candidate_theta_sha256'] == sha(candidate)
        selected = list(range(48, 96)) if ordinal == 0 else [1]
        assert [e['index'] for e in args['edits']] == selected
        for edit in args['edits']:
            theta_index = edit['index'] + 1 if ordinal == 0 else 97
            assert bytes.fromhex(edit['replacement_hex']) == forward[theta_index * 8:theta_index * 8 + 8]
            assert bytes.fromhex(edit['expected_hex']) == parent[theta_index * 8:theta_index * 8 + 8]
        assert args['expected_sha256'] == sha(parent_view if ordinal == 0 else intermediate)

    artifact_rows = []
    for name, before, after in (('PATCH_0.json', parent_view, intermediate), ('PATCH_1.json', intermediate, candidate_view),
                               ('RESTORE_1.json', candidate_view, intermediate), ('RESTORE_0.json', intermediate, parent_view)):
        receipt = load(name)
        directory = ROOT / 'runtime' / receipt['artifact_id']
        manifest = json.loads((directory / 'manifest.json').read_text())
        assert receipt['source_sha256'] == manifest['source_sha256'] == sha(before)
        assert receipt['sha256'] == manifest['target_sha256'] == sha(after)
        assert (directory / 'model.safetensors').read_bytes() == after
        assert not receipt['source_modified'] and not receipt['production_eligible'] and not receipt['behavior_evaluated']
        assert manifest['patch']['dtype'] == 'F64'
        staged = bytearray(before)
        for edit in manifest['patch']['changes']:
            offset = edit['file_offset']
            assert offset == manifest['patch']['tensor_file_offset'] + 8 * edit['index']
            assert staged[offset:offset + 8] == bytes.fromhex(edit['expected_hex'])
            replacement = bytes.fromhex(edit['replacement_hex'])
            assert len(replacement) == 8
            staged[offset:offset + 8] = replacement
        assert bytes(staged) == after
        assert receipt['changed_bytes'] == manifest['changed_bytes'] == sum(a != b for a, b in zip(before, after))
        artifact_rows.append({'receipt': name, 'artifact_id': receipt['artifact_id'], 'kind': manifest['kind'],
                              'source_sha256': sha(before), 'target_sha256': sha(after), 'changed_bytes': receipt['changed_bytes']})
    restore_calls = [r['params']['arguments']['artifact_id'] for r in calls if r['params']['name'] == 'weight_artifact_restore']
    assert restore_calls == [load('PATCH_1.json')['artifact_id'], load('PATCH_0.json')['artifact_id']]

    journal = [json.loads(line) for line in read('JOURNAL.jsonl').splitlines()]
    assert [r['sequence'] for r in journal] == list(range(1, 20))
    assert all(r['epoch'] == protocol['epoch'] for r in journal)
    inverse_j = next(r for r in journal if r['kind'] == 'native_inverse_prepared')
    transitions = [r for r in journal if r['kind'] == 'slot_transition']
    rejection_j = next(r for r in journal if r['kind'] == 'quality_rejected')
    assert inverse_j['active_generation'] == 0 and [r['generation'] for r in transitions] == [1, 2]
    assert inverse_j['sequence'] < transitions[0]['sequence'] < rejection_j['sequence'] < transitions[1]['sequence']
    assert [r['artifact_sha256'] for r in transitions] == [sha(candidate_view), sha(parent_view)]
    assert transitions[1]['head_sha256'] == sha(read('HEAD.json'))
    head = load('HEAD.json')
    assert head['predecessor_head_sha256'] == transitions[0]['head_sha256']
    assert head['epoch'] == protocol['epoch'] and head['generation'] == 2 and head['sha256'] == sha(parent_view)
    decision = load('BOUND_QUALITY_REJECTION.json')
    assert decision['input_head_sha256'] == transitions[0]['head_sha256']
    assert decision['generation'] == 1 and decision['epoch'] == protocol['epoch']
    assert not decision['quality_qualified'] and not decision['eligible_for_adoption']
    assert decision['transaction_parent'] == 'direct_joint196' and decision['evaluation_baseline_for_retained_mean_reason'] == 'E6'
    assert decision['retained_decision_sha256'] == sha((PREP / 'inputs/SAVED_QUALITY_REJECTION.json').read_bytes())
    assert rejection_j['decision_sha256'] == sha(read('BOUND_QUALITY_REJECTION.json'))

    report = {'schema': 'hepta.wsp.saved-transaction-byte-audit.v1', 'passed': True,
      'audited_original_files': 45, 'audited_original_bytes': 830696, 'changed_theta_indices': changed,
      'changed_words': 49, 'protected_words': 147, 'complete_words': 196, 'full_file_bytes': 2248,
      'header_bytes': 680, 'payload_changed_bytes': 354, 'hia_forward_only_mcp_replacement_source': True,
      'official_restore_uses_retained_rust_inverse_manifests': True, 'official_restore_equals_native_inverse': True,
      'mcp_responded_rpc': 16, 'mcp_tools': 14, 'notifications': 1, 'tool_counts': dict(counts),
      'native_calls_original_receipts': native_rows, 'new_native_calls_by_this_audit': 0,
      'new_model_DP_fit': 0, 'generation_trace': [0, 1, 2], 'inverse_prepared_in_generation': 0,
      'retained_quality_rejection': decision, 'runtime_artifact_verification': artifact_rows,
      'durable_original_job': status['job_id'], 'original_terminal': terminal,
      'header_research_event_and_epoch_are_unchanged_historical_lineage': True,
      'whole_transaction_hia_native': False, 'live_v9_export': False, 'production_adoption': False,
      'remote_archive_transport_remains_unknown': True,
      'audit_cpu_seconds': time.process_time() - cpu0, 'audit_wall_seconds': time.monotonic() - wall0}
    (ROOT / 'SAVED_TRANSACTION_AUDIT.json').write_text(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'passed': True, 'files': 45, 'bytes': 830696, 'changed': 49, 'protected': 147,
                      'responded_rpc': 16, 'native_reexecutions': 0, 'audit_cpu_seconds': report['audit_cpu_seconds']}))

if __name__ == '__main__':
    main()
