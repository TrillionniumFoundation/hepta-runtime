"""Prepared CPU grading of retained responses; no model, data draw, or fixture rerun."""
import importlib.metadata
import importlib.util
import itertools
import json
import os
from pathlib import Path
import signal
import sys
import threading
import time
import traceback
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from grader_io import check_manifest, check_pin, cpu_only, js, limits, pin, read, runtime_check, sha, tree_size, write_json
from exact_author import load
from qualify_once import loaded_identity

ARMS = ('base', 'published_edit', 'layer15_only', 'layer19_only')
INDICES = (956, 673, 1242, 721, 1177, 235, 457, 635)

def need(condition, reason):
    if not condition:
        raise RuntimeError(reason)

def restored_target(p):
    original = js(p['original_installed_manifest_pin'])
    old = Path(original['target'])
    new = Path(p['private_target'])
    need(original['status'] == 'INSTALLED_PRIVATE_TARGET_ONLY', 'ORIGINAL_INSTALL_STATUS')
    expected = {}
    for row in original['files']:
        rel = Path(row['path']).relative_to(old)
        need('..' not in rel.parts and str(rel) not in expected, 'ORIGINAL_TARGET_PATH')
        expected[str(rel)] = row
    observed = {str(f.relative_to(new)) for f in new.rglob('*') if f.is_file()}
    need(observed == set(expected), 'RESTORED_TARGET_FILESET')
    need(not any(f.is_symlink() for f in new.rglob('*')), 'RESTORED_TARGET_SYMLINK')
    for rel, rec in expected.items():
        check_pin(dict(rec, path=str(new / rel)))
    return {'original_manifest_sha256': p['original_installed_manifest_pin']['sha256'],
            'restored_files': len(expected), 'package_installations_in_this_event': 0,
            'path_remapping_only': True}

def inspect_cell(cell, ordinal, expected_protocol_pin, gold_rows):
    need(cell['ordinal'] == ordinal, 'CELL_ORDER')
    need(cell['protocol_pin'] == expected_protocol_pin, 'CELL_PROTOCOL_PIN')
    protocol = js(cell['protocol_pin'])
    arm, batch = ARMS[ordinal // 2], ordinal % 2
    active = protocol['active_cell']
    need(active['ordinal'] == ordinal and active['arm'] == arm and active['batch_id'] == batch
         and active['seed'] == batch and active['question_indices'] == list(INDICES[4 * batch:4 * batch + 4]),
         'FIXED_CELL_IDENTITY')
    need(protocol['status'] == 'FROZEN_APPROVED', 'ORIGINAL_CELL_FREEZE')
    need([r['index'] for r in protocol['questions']] == list(INDICES), 'CELL_QUESTION_ORDER')
    for question, gold in zip(protocol['questions'], gold_rows):
        need(question['question_sha256'] == sha(question['question'].encode()) == gold['question_sha256'],
             'GOLD_QUESTION_IDENTITY')
    owner = js(cell['owner_pin']) if cell['owner_pin'] else None
    worker = js(cell['worker_result_pin']) if cell['worker_result_pin'] else None
    for record in (owner, worker):
        if record is not None:
            need(record['event_key'] == protocol['event_key'] and
                 record['protocol_sha256'] == cell['protocol_pin']['sha256'] and
                 record['active_cell'] == active, 'RETURNED_CELL_IDENTITY')
    qualified = (owner is not None and worker is not None and
        owner['status'] == 'COMPLETE_ONE_FIXED_CELL' and owner['child_exit_code'] == 0 and
        owner['benchmark_generation_completed'] is True and owner['collection_complete'] is True and
        owner['final_owner_wall_within3570'] is True and
        worker['status'] == 'COMPLETE_ONE_FIXED_CELL_GENERATION')
    if qualified:
        need(worker['counts']['benchmark_examples'] == 4 and
             worker['counts']['generation_calls_completed'] == 1, 'QUALIFIED_CELL_COUNTS')
        need(worker['generation']['full_model_restored'] is True and
             worker['generation']['rows_completed'] == 4, 'QUALIFIED_FULL_MODEL_RESTORATION')
    need(len(cell['slots']) == 4, 'FOUR_EXPLICIT_SLOTS_PER_CELL')
    if any(x['response_pin'] is not None for x in cell['slots']):
        need(cell['retained_file_manifest_pin'] is not None, 'RETAINED_FILE_MANIFEST_REQUIRED')
        records = js(cell['retained_file_manifest_pin'])['files']
        need(isinstance(records, list) and len(records) <= 4096, 'RETAINED_MANIFEST_BOUNDS')
        bindings = {(r['path'], r['bytes'], r['sha256']) for r in records}
        need(len(bindings) == len(records), 'DUPLICATE_RETAINED_PIN')
    else:
        bindings = set()
    returned = []
    for i, slot in enumerate(cell['slots']):
        need(slot['batch_row'] == i, 'ROW_ORDER')
        index = INDICES[4 * batch + i]
        response_pin = slot['response_pin']
        row = None
        if response_pin is not None:
            need((response_pin['path'], response_pin['bytes'], response_pin['sha256']) in bindings,
                 'RESPONSE_NOT_IN_RETAINED_MANIFEST')
            row = js(response_pin)
            need(row['arm'] == arm and row['batch_id'] == batch and row['batch_row'] == i
                 and row['seed'] == batch and row['question_index'] == index, 'RESPONSE_IDENTITY')
            need(row['grading_status'] == 'NOT_GRADED_GENERATION_ONLY' and
                 row['gold_in_model_payload'] is False, 'RESPONSE_SCOPE')
            need(row['finish_reason'] in ('stop', 'length'), 'FINISH_REASON')
            tokens = row['generated_token_ids_including_EOS']
            need(isinstance(row['text'], str) and len(row['text'].encode()) <= 4 << 20 and
                 isinstance(tokens, list) and 1 <= len(tokens) <= 32768 and
                 all(type(x) is int and x >= 0 for x in tokens), 'RESPONSE_BOUNDS')
        elif qualified:
            raise RuntimeError('QUALIFIED_CELL_MISSING_RESPONSE')
        returned.append({'arm': arm, 'batch_id': batch, 'batch_row': i, 'question_index': index,
                         'qualified_cell': bool(qualified), 'response_pin': response_pin,
                         'row': row, 'cell_status': cell['terminal_scope'],
                         'missing_reason': slot.get('missing_reason')})
    return returned

def summarize(rows, qualified_only):
    eligible = [r for r in rows if r['status'] == 'GRADED' and
                (not qualified_only or r['qualified_cell'])]
    by = {(r['arm'], r['question_index']): r for r in eligible}
    need(len(by) == len(eligible), 'DUPLICATE_GRADED_SLOT')
    arms = []
    for arm in ARMS:
        selected = [by[(arm, i)] for i in INDICES if (arm, i) in by]
        arms.append({'arm': arm, 'planned_n': 8, 'available_n': len(selected),
                     'missing_or_unqualified_n': 8 - len(selected),
                     'correct': sum(r['correct'] for r in selected),
                     'lenient_correct_secondary': sum(r['lenient_correct'] for r in selected),
                     'available_accuracy': None if not selected else sum(r['correct'] for r in selected) / len(selected),
                     'all_eight_complete': len(selected) == 8})
    contrasts = []
    for a, b in itertools.combinations(ARMS, 2):
        paired = [(i, by[(a, i)], by[(b, i)]) for i in INDICES if (a, i) in by and (b, i) in by]
        contrasts.append({'left': a, 'right': b, 'planned_n': 8, 'paired_n': len(paired),
                          'indices': [i for i, _, _ in paired],
                          'right_better': sum(y['correct'] > x['correct'] for _, x, y in paired),
                          'left_better': sum(x['correct'] > y['correct'] for _, x, y in paired),
                          'equal': sum(x['correct'] == y['correct'] for _, x, y in paired)})
    return {'population': 'qualified_completed_cells' if qualified_only else 'all_retained_completed_responses_including_failed_cells',
            'arms': arms, 'all_six_predeclared_pairwise_contrasts': contrasts,
            'inferential_p_values': None, 'missing_is_not_wrong_or_success': True}

def main():
    raw = read(sys.argv[1], 1 << 20)
    need(sha(raw) == sys.argv[2], 'WORKER_PROTOCOL_SHA')
    p = json.loads(raw)
    out, budget = Path(p['output']), p['budget']
    limits(dict(budget, cpu_seconds=budget['worker_cpu_seconds']))
    start, cpu = time.monotonic(), time.process_time()
    result = {'status': 'FAILED', 'event_key': p['event_key'], 'protocol_sha256': sys.argv[2], 'slots_seen': 0,
              'rows_attempted': 0, 'rows_graded': 0, 'primary_invocations': 0,
              'lenient_predicate_invocations': 0, 'underlying_verify_invocations': None,
              'underlying_count_scope': 'Original author bodies are not instrumented or changed.',
              'model_calls': 0, 'generation_calls': 0, 'fixture_reruns': 0, 'package_installs': 0}
    try:
        result['source_before'] = check_manifest(p['source_manifest_pin'])
        result['inputs_before'] = check_manifest(p['input_manifest_pin'])
        result['runtime_before'] = runtime_check(p['python_profile_pin'])
        result['cpu_before'] = cpu_only()
        result['target_before'] = restored_target(p)
        qualification = js(p['original_fixture_result_pin'])
        need(qualification['status'] == 'FIXTURE_QUALIFICATION_COMPLETE' and
             qualification['fixture_rows_completed'] == 24 and qualification['fixture_passed'] == 24 and
             qualification['fixture_failed'] == 0, 'ORIGINAL_24_FIXTURE_QUALIFICATION')
        result['original_fixture_evidence_pin'] = p['original_fixture_result_pin']
        need(threading.current_thread() is threading.main_thread(), 'MAIN_THREAD_REQUIRED')
        need(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0), 'NO_TOTAL_ALARM_IN_GRADER')
        need(not any(importlib.util.find_spec(n) is not None for n in
                     ('math_verify', 'latex2sympy2_extended', 'antlr4', 'gmpy2', 'flint')),
             'UNDECLARED_ALREADY_VISIBLE_DEPENDENCY')
        before_path = list(sys.path)
        q, evaluator, projection = load(p)
        write_json(out / 'AUTHOR_PROJECTION.json', projection)
        q.mv()
        need(sys.path[:len(before_path)] == before_path and sys.path[len(before_path):] == [p['private_target']],
             'ORIGINAL_APPEND_ONLY_TARGET')
        need(q._timeouts() == 5, 'ORIGINAL_FIVE_SECOND_TIMEOUT')
        versions = {name: importlib.metadata.version(name) for name in p['expected_versions']}
        need(versions == p['expected_versions'], 'DEPENDENCY_VERSIONS')
        result['versions'] = versions
        for name in ('math_verify', 'latex2sympy2_extended', 'antlr4'):
            need(Path(sys.modules[name].__file__).resolve().is_relative_to(Path(p['private_target']).resolve()),
                 'PRIVATE_MODULE_ORIGIN')
        for name in ('sympy', 'mpmath'):
            need(str(Path(sys.modules[name].__file__).resolve().parent) == p['existing_package_roots'][name],
                 'EXISTING_MODULE_ORIGIN')
        cells = js(p['evidence_index_pin'])
        need(cells['study_key'] == p['study_key'] and len(cells['cells']) == 8, 'EIGHT_FIXED_CELLS')
        gold_rows = js(p['gold_pin'])
        need(isinstance(gold_rows, list) and len(gold_rows) == 8 and
             [r['index'] for r in gold_rows] == list(INDICES), 'EXACT_EIGHT_GOLD_INDICES')
        gold = {str(r['index']): r['answer'] for r in gold_rows}
        slots = []
        for ordinal, cell in enumerate(cells['cells']):
            slots.extend(inspect_cell(cell, ordinal, p['cell_protocol_pins'][ordinal], gold_rows))
        need(len(slots) == 32, 'ALL_32_SLOTS')
        result['loaded_before_pin'] = write_json(out / 'LOADED_BEFORE.private.json', loaded_identity(budget['loaded_hash_bytes']))
        returned = []
        with (out / 'SCORES_RETURNED.jsonl').open('xb') as f:
            for slot in slots:
                result['slots_seen'] += 1
                row = slot.pop('row')
                record = dict(slot, status='MISSING_RESPONSE_UNSCORED')
                if row is not None:
                    result['rows_attempted'] += 1
                    try:
                        pred, boxes = q.extract(row['text'])
                        result['primary_invocations'] += 1
                        good = q.is_correct(pred, gold[str(slot['question_index'])])
                        result['lenient_predicate_invocations'] += 1
                        loose = evaluator.lenient_correct(row['text'], pred, good, gold[str(slot['question_index'])])
                        record.update(status='GRADED', pred=pred, boxes=boxes, correct=bool(good),
                            lenient_correct=bool(loose), finish_reason=row['finish_reason'],
                            cut=row['finish_reason'] == 'length',
                            no_answer_finished=pred is None and row['finish_reason'] != 'length')
                        result['rows_graded'] += 1
                    except Exception as exc:
                        record.update(status='GRADING_ERROR_UNSCORED', error_type=type(exc).__name__,
                                      error=str(exc), traceback=traceback.format_exc())
                f.write((json.dumps(record, ensure_ascii=False, sort_keys=True) + '\n').encode())
                f.flush(); os.fsync(f.fileno()); returned.append(record)
        result['qualified_summary'] = summarize(returned, True)
        result['all_retained_response_summary_descriptive'] = summarize(returned, False)
        result['loaded_after_pin'] = write_json(out / 'LOADED_AFTER.private.json', loaded_identity(budget['loaded_hash_bytes']))
        result['source_after'] = check_manifest(p['source_manifest_pin'])
        result['inputs_after'] = check_manifest(p['input_manifest_pin'])
        result['runtime_after'] = runtime_check(p['python_profile_pin'])
        result['target_after'] = restored_target(p)
        result['cpu_after'] = cpu_only()
        need(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0), 'LIBRARY_LEFT_ALARM')
        need(tree_size(out) <= budget['output_bytes'], 'OUTPUT_LIMIT')
        need(result['rows_attempted'] == result['rows_graded'], 'GRADING_ERRORS_RETAINED_NO_RETRY')
        result['status'] = 'COMPLETE_GRADING_OF_AVAILABLE_SAVED_RESPONSES'
        result['full_32_response_generation_qualified'] = all(x['qualified_cell'] and x['status'] == 'GRADED' for x in returned)
    except BaseException as exc:
        result['error'] = {'type': type(exc).__name__, 'message': str(exc), 'traceback': traceback.format_exc()}
    result['worker_cpu_sample_seconds'] = time.process_time() - cpu
    result['worker_wall_sample_seconds'] = time.monotonic() - start
    result['sample_precedes_result_serialization'] = True
    write_json(out / 'RESULT.json', result)
    return 0 if result['status'] == 'COMPLETE_GRADING_OF_AVAILABLE_SAVED_RESPONSES' else 1

if __name__ == '__main__':
    raise SystemExit(main())
