"""A new, separately released REEVALUATION; never recreate an old grading journal."""
import json
import os
from pathlib import Path
import sys
import time
import traceback

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from grader_io import check_manifest, check_pin, js, pin, read, sha, tree_size, write_json

EVENT = 'wsp-qwen-r3-8192-saved-answer-reevaluation-4e1f-20261221-v1'
ORIGINAL_EVENT = 'wsp-qwen-r3-8192-fixed8-original-grader-4e1f-20261221-v1'
ORIGINAL_RESULT = {'bytes': 100879, 'sha256': '3776db686bd9fe446c3b4fa36a7594d94314498de05affdc21ca63f7b335ccc1'}
EXPECTED_COLUMNS = ['arm', 'correct', 'wrong', 'unknown', 'lenient_correct', 'length_count', 'primary_by_index']

def need(value, reason):
    if not value:
        raise RuntimeError(reason)

def require_expectation(observation, arms, indices):
    need(observation['schema'] == 'hepta.qwen.r3.tool-observed-projection.v1', 'OBSERVATION_SCHEMA')
    need({k: observation['result_' + k] for k in ('bytes', 'sha256')} == ORIGINAL_RESULT,
         'ORIGINAL_RESULT_OBSERVED_IDENTITY')
    need(observation['indices'] == list(indices) and observation['arm_columns'] == EXPECTED_COLUMNS,
         'OBSERVATION_ORDER')
    rows = observation['arms']
    need(len(rows) == 4 and [row[0] for row in rows] == list(arms), 'OBSERVED_FOUR_ARMS')
    for row in rows:
        need(len(row) == 7 and all(type(x) is int for x in row[1:6])
             and len(row[6]) == 8 and all(type(x) is bool for x in row[6]), 'OBSERVED_COUNTS_AND_BOOLEANS')
        need(row[1] == sum(row[6]) and row[2] == 8 - row[1] and row[3] == 0
             and 0 <= row[4] <= 8 and 0 <= row[5] <= 8, 'OBSERVED_COUNT_CONSISTENCY')
    need(observation['per_question_lenient_or_prediction_reconstructed'] is False,
         'NO_OLD_LENIENT_JOURNAL_RECONSTRUCTION')
    return rows

def compare_saved_new_result(result, observation, arms, indices):
    """Read only the new RESULT's saved metadata; never call an author predicate here."""
    expected = require_expectation(observation, arms, indices)
    analysis = result['analysis']
    need(analysis['planned_answers'] == 32 and analysis['planned_questions'] == 8
         and analysis['planned_cells'] == 8, 'FIXED_32_SLOTS')
    actual_arms = analysis['arms']
    need(len(actual_arms) == 4 and [row['arm'] for row in actual_arms] == list(arms), 'NEW_ARM_ORDER')
    contrasts = analysis['three_base_contrasts']
    need(len(contrasts) == 3, 'THREE_ORIGINAL_CONTRASTS')
    actual_vectors = {arm: None for arm in arms}
    for arm, contrast in zip(arms[1:], contrasts):
        need(contrast['edited'] == arm and contrast['base'] == arms[0], 'NEW_CONTRAST_ORDER')
        rows = contrast['per_question']
        need(len(rows) == 8 and [row['question_index'] for row in rows] == list(indices),
             'NEW_QUESTION_ORDER')
        edited = [row['edited'] for row in rows]; base = [row['base'] for row in rows]
        need(all(type(value) is bool for value in edited + base), 'ALL_PRIMARY_RETURNED')
        if actual_vectors[arms[0]] is not None:
            need(actual_vectors[arms[0]] == base, 'REPEATED_BASE_AGREEMENT')
        actual_vectors[arms[0]] = base; actual_vectors[arm] = edited
    comparisons = []
    for old, new in zip(expected, actual_arms):
        vector = actual_vectors[old[0]]
        need(new['planned'] == 8 and new['graded'] == 8 and new['quality_unknown'] == 0
             and new['lenient_known_secondary'] == 8, 'ALL_EIGHT_PRIMARY_AND_SECONDARY_RETURNS')
        need(new['known_correct'] == sum(vector) and new['known_wrong'] == 8 - sum(vector),
             'NEW_AGGREGATE_CONSISTENCY')
        comparisons.append({'arm': old[0], 'indices': list(indices),
            'expected_primary_by_index': old[6], 'REEVALUATION_primary_by_index': vector,
            'primary_equal_by_index': [a == b for a, b in zip(old[6], vector)],
            'expected_primary_correct': old[1], 'REEVALUATION_primary_correct': new['known_correct'],
            'expected_lenient_correct': old[4], 'REEVALUATION_lenient_correct': new['lenient_correct_secondary'],
            'primary_aggregate_equal': old[1] == new['known_correct'],
            'lenient_aggregate_equal': old[4] == new['lenient_correct_secondary'],
            'per_question_lenient_comparison_available': False,
            'new_length_count_descriptive': new['token_cap_complete_answers']})
    return {'all_32_primary_booleans_equal': all(all(row['primary_equal_by_index']) for row in comparisons),
            'all_four_primary_aggregates_equal': all(row['primary_aggregate_equal'] for row in comparisons),
            'all_four_lenient_aggregates_equal': all(row['lenient_aggregate_equal'] for row in comparisons),
            'arms': comparisons,
            'not_compared_because_original_records_are_missing': ['per-question lenient boolean',
                'extracted prediction', 'boxes', 'original PRIMARY_RETURNED/SCORES_RETURNED bytes'],
            'new_record_origin': 'REEVALUATION; not recovered original grading records'}

def main():
    raw = read(sys.argv[1], 1 << 20)
    need(sha(raw) == sys.argv[2], 'REEVALUATION_PROTOCOL_SHA')
    protocol = json.loads(raw)
    need(protocol['event_key'] == EVENT and protocol['status'] == 'APPROVED_ONCE'
         and protocol['stage'] == 'grade_saved_cells', 'NEW_REEVALUATION_RELEASE_REQUIRED')
    spec = protocol['reevaluation']
    need(spec['kind'] == 'DUPLICATE_SAVED_ANSWER_SCORING_VALIDATION'
         and spec['original_event_key'] == ORIGINAL_EVENT
         and spec['original_full_RESULT_and_journals_remain_missing'] is True
         and spec['new_records_label'] == 'REEVALUATION'
         and spec['original_worker_calls_maximum'] == 1
         and spec['retry_permitted'] is False, 'REEVALUATION_SCOPE')
    out = Path(protocol['output'])
    need('REEVALUATION' in out.parts and out.is_dir() and not out.is_symlink(), 'NEW_OUTPUT_NAMESPACE')
    need(Path(protocol['claim']).name == 'r3_8192_saved_answers_REEVALUATION_v1.json', 'NEW_CLAIM_NAMESPACE')
    claim = json.loads(read(protocol['claim']))
    need(os.getppid() > 1 and claim['pid'] == os.getppid() and claim['event_key'] == EVENT
         and claim['protocol_sha256'] == sys.argv[2] and claim['status'] == 'CLAIMED_BEFORE_CHILD',
         'LIVE_NEW_OWNER')
    check_pin(protocol['worker_pin']); check_pin(spec['original_scoring_worker_pin'])
    need(Path(__file__).resolve() == Path(protocol['worker_pin']['path']).resolve(), 'WRAPPER_SOURCE')
    observation_raw = check_pin(spec['observed_expectation_pin'])
    observation = json.loads(observation_raw)
    from fixed_summary import ARMS, INDICES
    require_expectation(observation, ARMS, INDICES)
    for original_claim in spec['original_claims_read_only_pins']:
        check_pin(original_claim)
        need(original_claim['path'] != protocol['claim'], 'ORIGINAL_CLAIM_NOT_REUSED')
    need(not (out / 'REEVALUATION_INTENT.json').exists() and not (out / 'RESULT.json').exists(),
         'CREATE_ONLY_REEVALUATION')
    write_json(out / 'REEVALUATION_INTENT.json', {'schema': 'hepta.qwen.saved-answer-reevaluation.intent.v1',
        'event_key': EVENT, 'protocol_sha256': sys.argv[2], 'new_records_label': 'REEVALUATION',
        'original_event_key': ORIGINAL_EVENT, 'original_missing_result_identity': ORIGINAL_RESULT,
        'original_full_RESULT_and_journals_remain_missing': True,
        'expected_observation_pin': spec['observed_expectation_pin'],
        'maximum_additional_extract_primary_lenient_calls_each': 32,
        'original_scoring_worker_calls_maximum': 1, 'no_retry': True})
    started, cpu = time.monotonic(), time.process_time()
    receipt = {'schema': 'hepta.qwen.saved-answer-reevaluation.comparison.v1',
        'status': 'FAILED_OR_INCOMPLETE_NO_RETRY', 'event_key': EVENT,
        'protocol_sha256': sys.argv[2], 'original_event_key': ORIGINAL_EVENT,
        'new_records_label': 'REEVALUATION', 'original_full_RESULT_and_journals_remain_missing': True,
        'original_worker_calls_started': 0, 'original_worker_calls_returned': 0,
        'original_worker_returncode': None, 'comparison': None,
        'additional_calls': None, 'model_calls': 0, 'generation_calls': 0,
        'tokenizer_decode_calls': 0, 'fixture_reruns': 0, 'automatic_retry': False,
        'expected_observation_pin': spec['observed_expectation_pin']}
    passed = False
    try:
        import score_saved_cells_r2
        need(Path(score_saved_cells_r2.__file__).resolve() == Path(spec['original_scoring_worker_pin']['path']).resolve(),
             'EXACT_ORIGINAL_WORKER_MODULE')
        # This is the sole author-scoring entry. It is never retried, including after failure.
        receipt['original_worker_calls_started'] = 1
        returncode = score_saved_cells_r2.main()
        receipt['original_worker_calls_returned'] = 1
        receipt['original_worker_returncode'] = returncode
        result_pin = pin(out / 'RESULT.json', 16 << 20)
        result = json.loads(check_pin(result_pin, 16 << 20))
        receipt['REEVALUATION_result_pin'] = result_pin
        need(result['event_key'] == EVENT and result['protocol_sha256'] == sys.argv[2], 'NEW_RESULT_IDENTITY')
        call_keys = ('extract_invocations', 'primary_invocations', 'lenient_predicate_invocations',
                     'primary_returns_completed', 'lenient_returns_completed', 'rows_attempted', 'rows_graded')
        receipt['additional_calls'] = {key: result.get(key) for key in call_keys}
        receipt['underlying_original_verify_invocations'] = result.get('underlying_verify_invocations')
        need(returncode == 0 and result['status'] == 'COMPLETE_GRADING_OF_AVAILABLE_SAVED_RESPONSES',
             'NEW_ORIGINAL_WORKER_MUST_COMPLETE')
        need(all(type(result[key]) is int and result[key] == 32 for key in call_keys)
             and result['slots_seen'] == 32 and result['lenient_errors'] == 0 and result['all_32_known'] is True,
             'EXACTLY_32_NEW_EXTRACT_PRIMARY_LENIENT_RETURNS')
        need(all(result[key] == 0 for key in ('model_calls', 'generation_calls', 'tokenizer_decode_calls',
             'fixture_reruns', 'package_installs', 'network_calls')), 'NO_ADDITIONAL_MODEL_OR_FIXTURE')
        receipt['comparison'] = compare_saved_new_result(result, observation, ARMS, INDICES)
        same = all(receipt['comparison'][key] for key in ('all_32_primary_booleans_equal',
            'all_four_primary_aggregates_equal', 'all_four_lenient_aggregates_equal'))
        receipt['status'] = 'REEVALUATION_MATCH' if same else 'REEVALUATION_DIFFERENCE_NO_RETRY'
        passed = same
    except BaseException as exc:
        receipt['error'] = {'type': type(exc).__name__, 'message': str(exc), 'traceback': traceback.format_exc()}
        passed = False
    try:
        receipt['new_record_pins'] = [pin(out / name, 16 << 20) for name in
            ('RESULT.json', 'PRIMARY_RETURNED.jsonl', 'SCORES_RETURNED.jsonl') if (out / name).is_file()]
        need(check_pin(spec['observed_expectation_pin']) == observation_raw, 'EXPECTED_OBSERVATION_AFTER')
        receipt['source_after_wrapper'] = check_manifest(protocol['source_manifest_pin'])
        receipt['inputs_after_wrapper'] = check_manifest(protocol['input_manifest_pin'])
        for original_claim in spec['original_claims_read_only_pins']:
            check_pin(original_claim)
        receipt['original_claims_unchanged'] = True
        need(tree_size(out) + (1 << 20) <= protocol['budget']['output_bytes'], 'COMPARISON_OUTPUT_RESERVE')
    except BaseException as exc:
        receipt['closure_error'] = {'type': type(exc).__name__, 'message': str(exc), 'traceback': traceback.format_exc()}
        passed = False
    receipt['acceptance'] = passed
    if not passed and receipt['status'] == 'REEVALUATION_MATCH':
        receipt['status'] = 'REEVALUATION_MATCH_WITH_FAILED_ENGINEERING_CLOSURE_NO_RETRY'
    receipt['wrapper_child_cpu_before_comparison_serialization'] = time.process_time() - cpu
    receipt['wrapper_child_wall_before_comparison_serialization'] = time.monotonic() - started
    receipt['cost_scope'] = 'Same-process original scorer plus comparison and final pin closure; excludes wrapper precheck and final comparison serialization. Original unchanged owner/outer record the complete waited child lifetime. Never add nested samples.'
    body = (json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()
    need(len(body) <= 1 << 20, 'COMPARISON_RECEIPT_LIMIT')
    write_json(out / 'REEVALUATION_COMPARISON.json', receipt)
    return 0 if passed else 1

if __name__ == '__main__':
    raise SystemExit(main())
