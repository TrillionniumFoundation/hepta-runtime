"""Read-only acceptance of one completed owner test; no HIA or model import."""
import hashlib
import json
import os
import stat
from pathlib import Path

IMPLEMENTATION = '9573c412241ad341b166d24a754659de182bcd1bbcbedba56a6bd9a10309e27a'
R3 = '90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff'
R1 = 'fcfcab250494f24bdbf63d086aa6b8246ac35e13f4978cfb432eb033feb29348'
KERNEL = 'a9198b3b9a10478897af5bdf5d51de48dab1a6f176da563efef495fd65d0e49d'


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def read(path, root=None, limit=1 << 20):
    p = Path(path)
    st = p.lstat()
    require(stat.S_ISREG(st.st_mode) and not p.is_symlink() and st.st_nlink == 1, 'regular single-link file')
    require(p.resolve() == p and st.st_size <= limit, 'file path or extent')
    if root is not None:
        require(p.is_relative_to(Path(root).resolve()), 'file escapes output root')
    data = p.read_bytes()
    end = p.stat()
    require((st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns) ==
            (end.st_dev, end.st_ino, end.st_size, end.st_mtime_ns, end.st_ctime_ns), 'file changed while read')
    return data


def doc(path, root=None, limit=1 << 20):
    return json.loads(read(path, root, limit), object_pairs_hook=unique_pairs)


def integer(value, expected, label):
    require(type(value) is int and value == expected, label)


def false_fields(value, names):
    for name in names:
        require(value.get(name) is False, 'required false field: ' + name)


def list_files(root, max_files=510, max_bytes=14 << 20):
    root = Path(root)
    require(root.is_dir() and root.resolve() == root, 'output directory')
    files = []
    total = 0
    for directory, dirs, names in os.walk(root, followlinks=False):
        for name in dirs:
            require(not (Path(directory) / name).is_symlink(), 'output directory symlink')
        for name in names:
            path = Path(directory) / name
            data = read(path, root)
            total += len(data)
            files.append({'path': str(path.relative_to(root)), 'bytes': len(data), 'sha256': sha(data)})
            require(len(files) <= max_files and total <= max_bytes, 'bounded complete output set')
    return {'files': sorted(files, key=lambda e: e['path']), 'count': len(files), 'bytes': total}


def journal_prefix(root):
    """Observations only: intent never means that the target actually ran."""
    result = {'intent_files': [], 'returned_files': [], 'errors': [], 'complete_test_claimed': False}
    root = Path(root)
    if not root.exists():
        return result
    for filename, field in [('native.intent.json', 'intent_files'), ('native.returned.json', 'returned_files')]:
        for path in sorted(root.rglob(filename)):
            if len(result[field]) >= 8:
                result['errors'].append('more than eight ' + filename)
                break
            try:
                data = read(path, root)
                result[field].append({'path': str(path), 'bytes': len(data), 'sha256': sha(data)})
            except BaseException as error:
                result['errors'].append(str(path) + ': ' + type(error).__name__ + ': ' + str(error))
    return result


def expected_inputs(fixture):
    answer = {}
    for name in ('r3', 'r1', 'r3_head', 'r1_head'):
        pin = fixture[name]
        data = read(pin['path'], limit=2 << 20)
        require(len(data) == pin['bytes'] and sha(data) == pin['sha256'], 'fixed input: ' + name)
        answer[name] = data
    require(sha(answer['r3']) == R3 and sha(answer['r1']) == R1, 'original model identities')
    require(len(answer['r3_head']) == len(answer['r1_head']) == 1568 and
            answer['r3_head'][1176:] == answer['r1_head'][1176:], 'complete head and Belief words')
    return answer


def all_journals(root, fixture):
    root = Path(root)
    intents = sorted(root.rglob('native.intent.json'))
    returned = sorted(root.rglob('native.returned.json'))
    require(len(intents) == 6 and len(returned) == 5, 'independent native intent/returned counts')
    fixed = expected_inputs(fixture)
    receipts = []
    directions = {0: 0, 1: 0}
    for path in returned:
        native = doc(path, root)
        intent = doc(path.with_name('native.intent.json'), root)
        request_raw = read(path.with_name('request.json'), root)
        request = json.loads(request_raw, object_pairs_hook=unique_pairs)
        digest = sha(request_raw)
        require(native['schema'] == 'hepta.weight.gzip-f64-native-return.v1' and
                intent['schema'] == 'hepta.weight.gzip-f64-native-intent.v1' and
                request['schema'] == 'hepta.weight.gzip-f64-request.v1', 'native journal schemas')
        require(native['request_digest'] == intent['request_digest'] == digest, 'actual original request digest')
        require(request['implementation'] == IMPLEMENTATION and request['kernel']['kernel_sha256'] == KERNEL,
                'implementation/kernel actual request binding')
        require(request['kernel'] == intent['kernel'], 'intent kernel identity')
        op = request['operation']
        direction = op['direction']
        require(type(direction) is int and direction in (0, 1), 'native direction')
        integer(op['generation'], direction, 'native generation')
        directions[direction] += 1
        source = fixed['r3_head' if direction == 0 else 'r1_head']
        target = fixed['r1_head' if direction == 0 else 'r3_head']
        output = bytes.fromhex(native['output_hex'])
        require(output == target and output[1176:] == source[1176:], 'actual full output_hex and retained Belief')
        receipt = native['receipt']
        integer(receipt['status'], 0, 'complete u64 status')
        integer(receipt['actual_patch_calls'], 1, 'one actual native return')
        require(receipt['passed'] is True and receipt['input_unchanged'] is True and
                receipt['canaries_unchanged'] is True and receipt['rejected_output_unchanged'] is None, 'buffer receipt')
        require(receipt['snapshot_sha256'] == intent['source_head_sha256'] == sha(source), 'full source head')
        require(receipt['output_sha256'] == intent['expected_complete_output_sha256'] == sha(output), 'full output hash')
        for field in ('request_sha256', 'expected_header_sha256'):
            require(receipt[field] == intent[field], 'native original intent: ' + field)
        require(op['request']['expected_source_head_sha256'] == sha(source) and
                op['request']['expected_target_head_sha256'] == sha(target), 'typed source/target head request')
        require(op['request']['expected_source_sha256'] == (R3 if direction == 0 else R1) and
                op['request']['expected_target_sha256'] == (R1 if direction == 0 else R3), 'full checkpoint request')
        receipts.append({'path': str(path.relative_to(root)), 'direction': direction, 'request_digest': digest,
                         'receipt': receipt, 'complete_return_file_sha256': sha(read(path, root))})
    require(directions == {0: 3, 1: 2}, 'three forward and two inverse calls')
    synthetic = doc(root / 'SYNTHETIC_INVERSE_UNKNOWN_PREFIX.json', root)
    require(synthetic['synthetic'] is True and synthetic['real_crash_recovery_claimed'] is False,
            'explicit synthetic inverse prefix')
    integer(synthetic['inverse_native_calls_so_far'], 0, 'no synthetic inverse call')
    folder = Path(synthetic['journal'])
    require(folder.resolve().is_relative_to(root), 'synthetic journal ownership')
    require(sha(read(folder / 'native.intent.json', root)) == synthetic['native_intent_sha256'], 'synthetic intent exact bytes')
    require(sha(read(folder / 'request.json', root)) == synthetic['request_binding_sha256'], 'synthetic request exact bytes')
    unreturned = [p for p in intents if not p.with_name('native.returned.json').exists()]
    require(unreturned == [folder / 'native.intent.json'], 'only the declared synthetic intent lacks return')
    require(not (folder / 'outcome.json').exists(), 'incomplete inverse cannot have outcome')
    return {'real_returned': 5, 'all_intents': 6, 'directions': directions, 'synthetic_unreturned': str(folder),
            'returns': receipts, 'native_replay_performed_by_checker': False}


def check_artifact(subject, expected_model, expected_head, root, generation, direction):
    require(subject['schema'] == 'hepta.weight.gzip-f64-evaluation-subject.v1', 'actual artifact subject')
    integer(subject['generation'], generation + 1, 'subject publication generation')
    false_fields(subject, ('source_modified', 'incumbent_pointer_modified', 'production_eligible', 'behavior_evaluated_by_owner'))
    raw = read(subject['artifact_path'], root)
    manifest = doc(subject['manifest_path'], root)
    require(raw == expected_model and sha(raw) == subject['target_sha256'], 'full model artifact readback')
    require(bytes.fromhex(manifest['complete_head_hex']) == expected_head and subject['head196_sha256'] == sha(expected_head),
            'whole retained 196-word head')
    require(manifest['artifact_id'] == subject['artifact_id'] and manifest['owner_sha256'] == subject['owner_sha256'] and
            manifest['implementation_sha256'] == IMPLEMENTATION and manifest['kernel'] == subject['kernel'], 'artifact owner identity')
    integer(manifest['operation']['generation'], generation, 'manifest generation')
    integer(manifest['operation']['direction'], direction, 'manifest direction')
    require(manifest['operation']['original_r3_sha256'] == R3, 'original R3 lineage')
    return manifest


def check_rejection(value, known, root, fixture):
    output = value['outcome']
    validation = output['validation_outcome']
    gate = validation['gate']
    false_fields(output, ('model_quality_admitted', 'NDU_quality_admitted', 'incumbent_pointer_modified', 'production_eligible'))
    require(output['complete_original_gzip_restored'] is True and output['failed_candidate_preserved'] is True and
            output['source_gzip_sha256'] == R3 and validation['recovery_complete'] is True and gate['passed'] is False and
            validation['accepted_research_evidence'] is False, 'rejection and completed recovery')
    if known:
        require(output['saved_value_status'] == 'KNOWN_STRICT_COMMON_LAW_ROOT_LOSS', 'known loss status')
        evidence = gate['evidence']
        require(evidence['completed_saved_value_evidence'] is True and evidence['value_rejection'] is True and
                evidence['reason'] == 'six_strict_common_law_root_losses' and len(evidence['strict_negative_root_bounds']) == 6,
                'completed value branch on the actual subject')
        prior = evidence['previous_original46686']
        require(prior['original46686_admitted'] is False and len(prior['old_failed_indices']) == 23 and
                len(prior['new_failed_indices']) == 4, 'prior structural failures retained')
    else:
        require(output['saved_value_status'] == 'UNKNOWN_OR_INVALID_SAVED_EVIDENCE' and
                gate.get('evidence') is None and isinstance(gate.get('error'), str), 'UNKNOWN not a known value result')
    fixed = expected_inputs(fixture)
    forward = check_artifact(output['forward_subject'], fixed['r1'], fixed['r1_head'], root, 0, 0)
    inverse = check_artifact(validation['restored_subject'], fixed['r3'], fixed['r3_head'], root, 1, 1)
    require(inverse['operation']['parent_artifact_id'] == forward['artifact_id'] and
            inverse['owner_sha256'] == forward['owner_sha256'] and inverse['kernel'] == forward['kernel'], 'same owner inverse lineage')
    require(bytes.fromhex(forward['source_gzip_hex']) == fixed['r3'] and
            bytes.fromhex(inverse['source_gzip_hex']) == fixed['r1'], 'both complete original gzip sides retained')
    return {'known_value_rejection': known, 'complete_R3_gzip_restored': True, 'failed_R1_retained': True,
            'forward_artifact': forward['artifact_id'], 'restored_artifact': inverse['artifact_id']}


def same_json_types(left, right):
    # In particular 3.0 is not the integer 3, and bool is not an integer.
    if type(left) is not type(right):
        return False
    if type(right) is dict:
        return set(left) == set(right) and all(same_json_types(left[k], right[k]) for k in right)
    if type(right) is list:
        return len(left) == len(right) and all(same_json_types(a, b) for a, b in zip(left, right))
    return left == right


def check_directional_metadata(root, result):
    raw = read(root / '00_DIRECTIONAL_COUNT_GATE.json', root, 128 << 10)
    require(sha(raw) == result['directional_count_report_sha256'], 'complete actual metadata report bytes')
    actual = json.loads(raw, object_pairs_hook=unique_pairs)
    require(actual['schema'] == 'hepta.real24-owner.directional-residual-count-qualification.v1'
            and actual['passed'] is True, 'directional metadata terminal')
    integer(actual['accepted'], 6, 'six accepted metadata cases')
    integer(actual['rejected'], 16, 'sixteen refused metadata cases')
    integer(actual['new_native_or_value_or_model_or_DP_calls'], 0, 'metadata gate has no scientific calls')
    for field, expected in [('directional_count_cases',22), ('directional_count_accepted',6),
                            ('directional_count_rejected',16)]:
        integer(result[field], expected, field)
    def row(positive, negative, zero, direction):
        return {'direction':direction,'positive_numerators':positive,'negative_numerators':negative,
                'zero_numerators':zero,'mathematically_refused_rows':0,'first_refused_row':(1<<64)-1}
    expected = [
        ('lower_positive',row(3,0,0,1),1,True),
        ('upper_negative',row(0,3,0,2),2,True),
        ('lower_reverse_sign',row(0,3,0,1),1,False),
        ('upper_reverse_sign',row(3,0,0,2),2,False),
        ('lower_all_zero',row(0,0,3,1),1,True),
        ('upper_all_zero',row(0,0,3,2),2,True),
        ('lower_positive_and_zero',row(2,0,1,1),1,True),
        ('upper_negative_and_zero',row(0,2,1,2),2,True),
        ('lower_mixed_signs',row(1,1,1,1),1,False),
        ('upper_mixed_signs',row(1,1,1,2),2,False),
        ('incomplete_count',row(2,0,0,1),1,False),
        ('excess_count',row(4,0,0,1),1,False),
        ('count_sum_overflow',row((1<<64)-1,0,1,1),1,False),
        ('direction_mismatch',row(3,0,0,2),1,False),
        ('unknown_direction',row(0,0,3,3),3,False),
    ]
    for name, field, value in [
        ('negative_integer_count','positive_numerators',-1),
        ('string_count','positive_numerators','3'),
        ('floating_count','positive_numerators',3.0),
        ('null_count','positive_numerators',None),
        ('unexpected_first_refusal','first_refused_row',0),
        ('nonzero_refusal_count','mathematically_refused_rows',1),
    ]:
        input_ = row(3,0,0,1)
        input_[field] = value
        expected.append((name,input_,1,False))
    missing = row(3,0,0,1)
    del missing['zero_numerators']
    expected.append(('missing_count',missing,1,False))
    require(type(actual['cases']) is list and len(actual['cases']) == len(expected) == 22,
            'complete frozen metadata case set')
    for case, (name,input_,direction,accept) in zip(actual['cases'],expected):
        require(type(case) is dict and set(case) == {'name','input','states','expected_direction',
                'expected_accept','actual_accept','error'}, 'closed metadata case fields')
        require(case['name'] == name and same_json_types(case['input'],input_), 'frozen typed metadata input')
        integer(case['states'],3,'fixed metadata state count')
        integer(case['expected_direction'],direction,'fixed metadata direction')
        require(case['expected_accept'] is accept and case['actual_accept'] is accept,
                'actual metadata accept/refuse outcome')
        require(case['error'] is None if accept else type(case['error']) is str and len(case['error']) > 0,
                'actual metadata error presence')
    return {'cases':22,'accepted':6,'rejected':16,'report_sha256':sha(raw),
            'complete_typed_inputs_and_actual_outcomes_verified':True,'new_native_value_model_DP':0}


def check_complete(root, fixture):
    root = Path(root).resolve()
    result = doc(root / 'RESULT.json', root)
    require(result['schema'] == 'hepta.real24-owner-native-functional-result.v1' and result['passed'] is True and
            len(result['cases']) == 10, 'fixed ten-case terminal')
    for field, expected in [('expected_actual_patch_calls', 5), ('observed_completed_patch_calls', 5),
                            ('value_consumer_completed_known_loss', 2), ('value_consumer_unknown_evidence', 1),
                            ('consumer_owner_or_generation_mismatch_refusals', 2), ('genuine_forward_invocations', 3),
                            ('genuine_inverse_invocations', 2), ('synthetic_unknown_inverse_prefixes', 1),
                            ('completed_reconciliation_native_calls', 0), ('unknown_inverse_reconciliation_native_calls', 0),
                            ('original46686_gate_invocations', 0), ('new_value_native_Actor_DP_training_calls', 0),
                            ('new_HIA_builds', 0)]:
        integer(result[field], expected, field)
    directional = check_directional_metadata(root, result)
    false_fields(result, ('actual_crash_recovery_claimed', 'MCP_transport_exercised', 'production_eligible', 'active_incumbent_pointer_modified'))
    require(result['all_original_inputs_complete_readback_equal'] is True and result['prior_original46686_failure_preserved'] is True,
            'original bytes and failed domain retained')
    names = ['01_KNOWN_LOSS_RETURN.json', '02_COMPLETED_RECONCILIATION.json', '07_UNKNOWN_RETURN.json', '08_BLOCKED_FORWARD_RETURN.json']
    values = [doc(root / name, root) for name in names]
    for actual, expected in zip(values, [2, 0, 2, 1]):
        integer(actual['actual_native_patch_calls_this_invocation'], expected, 'actual normal return calls')
    require(values[1]['outcome'] == values[0]['outcome'], 'completed reconcile exact original outcome')
    known = check_rejection(values[0], True, root, fixture)
    unknown = check_rejection(values[2], False, root, fixture)
    for ordinal in (9, 10):
        report = doc(root / f'{ordinal:02}_INVERSE_UNKNOWN.json', root)
        require(report['expected_error'] is True and report['inverse_intent_unchanged'] is True and
                report['failed_candidate_retained'] is True and report['synthetic_unknown_prefix'] is True and
                report['actual_crash_recovery_claimed'] is False, 'retained incomplete inverse')
        integer(report['new_native_inverse_calls'], 0, 'no inverse replay')
        require('UNKNOWN native completion' in report['error'] and 'native replay is forbidden' in report['error'], 'original inverse refusal')
        gate = report['completed_value_gate']
        require(gate['passed'] is False and gate['evidence']['completed_saved_value_evidence'] is True and
                gate['evidence']['value_rejection'] is True, 'negative value survives incomplete inverse')
    journal = all_journals(root, fixture)
    files = list_files(root)
    return {'schema': 'hepta.real24-owner.independent-saved-output-check.v3', 'passed': True,
            'actual_normal_return_calls': [2, 0, 2, 1], 'independent_journal_accounting': journal,
            'known_loss_recovery': known, 'unknown_evidence_recovery': unknown, 'files': files,
            'directional_metadata': directional,
            'MCP_transport_exercised': False, 'actual_crash_recovery_claimed': False, 'production_eligible': False,
            'new_native_model_DP_by_this_checker': 0}
