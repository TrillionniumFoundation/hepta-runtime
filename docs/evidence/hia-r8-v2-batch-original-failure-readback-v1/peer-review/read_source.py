"""Independent static read of the exact fixed-artifact reader successor.

This script reads source as bytes and AST only. It does not import or execute
the reader, its helper, tests, workflow, archive contents, or network commands.
"""
from pathlib import Path
import ast
import hashlib
import json
import time

ROOT = Path('/workspace/scratch/a0c846c577cc/runtime-v2-batch-failure-reader-v1')
OUT = Path(__file__).parent
START = time.monotonic_ns()


def pin(raw):
    return {
        'bytes': len(raw),
        'sha256': hashlib.sha256(raw).hexdigest(),
        'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest(),
    }


def nodes(raw):
    source = raw.decode('utf-8')
    return {n.name: ast.get_source_segment(source, n)
            for n in ast.parse(source).body
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}


review = json.loads((ROOT / 'review.json').read_bytes())
paths = [row['path'] for row in review['files']]
before = {p: (ROOT / 'before' / p).read_bytes() for p in paths}
after = {p: (ROOT / 'after' / p).read_bytes() for p in paths}
for row in review['files']:
    assert pin(after[row['path']]) == {k: row[k] for k in ('bytes', 'sha256', 'git_blob')}

reader = '.github/scripts/read_fixed_failure.py'
helper = '.github/scripts/transport_original_artifact.py'
controls = '.github/scripts/test_fixed_failure.py'
workflow = '.github/workflows/read-r8-fixed-batch-failure.yml'
assert pin(after[reader])['git_blob'] == '7fa8f5f8d93e6fabfdaf61e1b9c73171995f72c2'
assert len(review['edits']) == 9
forward = before[reader].decode()
for edit in review['edits']:
    assert edit['count'] == 1 and forward.count(edit['before']) == 1
    forward = forward.replace(edit['before'], edit['after'], 1)
assert forward.encode() == after[reader]
inverse = after[reader].decode()
for edit in reversed(review['edits']):
    assert inverse.count(edit['after']) == 1
    inverse = inverse.replace(edit['after'], edit['before'], 1)
assert inverse.encode() == before[reader]

assert before[helper] == after[helper]
assert before[controls] == after[controls]
old_nodes, new_nodes = nodes(before[reader]), nodes(after[reader])
assert old_nodes.keys() == new_nodes.keys()
changed = [n for n in old_nodes if old_nodes[n] != new_nodes[n]]
assert changed == ['main']
assert [n for n in old_nodes if n != 'main'] == review['unchanged_functions_and_classes']

old_branch = b'evidence/hia-r8-batch-original-failure-readback-20261204-a0c846c577cc-v1'
new_branch = b'evidence/hia-r8-v2-batch-original-failure-readback-20261204-a0c846c577cc-v1'
assert before[workflow].count(old_branch) == after[workflow].count(new_branch) == 1
assert before[workflow].replace(old_branch, new_branch, 1) == after[workflow]
assert after[workflow].replace(new_branch, old_branch, 1) == before[workflow]

constants = {}
for n in ast.parse(after[reader]).body:
    if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
        try:
            constants[n.targets[0].id] = ast.literal_eval(n.value)
        except ValueError:
            pass
assert constants['LIMIT'] == 300 and constants['CLEANUP'] == 3
assert constants['RUN'] == 47357168267 and constants['JOB'] == 145138295283
assert constants['HEAD'] == '68c938c834a7d88be8a902d6039ec9de0e5da9ce'
assert constants['ARTIFACT']['id'] == 15854499611
assert constants['ARTIFACT']['bytes'] == 1093679272
assert constants['ARTIFACT']['sha256'] == 'ea66d01a737963cfb430325ee7db9127c42ca45fb960a4709d9af3f124c85917'
assert constants['HELPER'] == {k: pin(after[helper])[k] for k in ('bytes', 'sha256')}
assert 'OUTER_STDERR' not in constants
tests = ast.parse(after[controls])
test_ids = [n.name + '.' + m.name for n in tests.body if isinstance(n, ast.ClassDef)
            for m in n.body if isinstance(m, ast.FunctionDef) and m.name.startswith('test_')]
assert len(test_ids) == 6

report = {
    'schema': 'hepta.runtime.fixed-failure-reader-independent-source-review.v1',
    'status': 'GO_EXACT_DATA_ONLY_READER_SUCCESSOR',
    'source_only': True,
    'reader_or_tests_executed_in_this_review': False,
    'artifact_downloaded_or_executed_in_this_review': False,
    'native_workload_run_or_qualification_promoted': False,
    'four_complete_before_after_files': [
        {'path': p, 'before': pin(before[p]), 'after': pin(after[p])} for p in paths],
    'review_document': pin((ROOT / 'review.json').read_bytes()),
    'all_nine_forward_and_inverse_edits_full_byte_equal': True,
    'only_changed_top_level_function': changed,
    'all_other_top_level_functions_and_classes_full_text_equal': [n for n in old_nodes if n != 'main'],
    'helper_complete_bytes_unchanged_and_exact_pin_checked': True,
    'six_controls_complete_bytes_unchanged': test_ids,
    'workflow_exactly_one_branch_literal_changed_forward_and_inverse': True,
    'original_limits_unchanged': {
        'wall_seconds': 300, 'cleanup_seconds': 3,
        'logical_bytes': 16 << 30, 'selected_member_bytes': 64 << 20,
        'selected_total_bytes': 128 << 20,
        'workflow_job_minutes': 10,
    },
    'manual_full_source_review_findings': [
        'The loaded executable Python helper is fixed by complete byte length and SHA, and is the unchanged repository helper, not an archive member.',
        'The official run/head/attempt/repository, failed job and failed step, and artifact ID/name/length/SHA are all checked before using the archive.',
        'The full official ZIP is hashed before and after extraction; every outer member is CRC and SHA checked and its complete written bytes independently read back through anchored no-follow directory descriptors.',
        'Only the fixed host zstd decoder is started for the inner tar; archived file names are data labels, regular payloads are fully hashed, and retained files use create-only flat names. Links and FIFOs are counted without following them.',
        'The replacement stderr check selects exactly one outer stderr after whole-ZIP and per-member validation, records its complete observed length and SHA, and does not compare it to an unrelated older failure.',
        'Readback success remains distinct from the original failure: old_batch_status=FAIL, batch_rerun=false, archive_programs_executed=false and native_qualification_promoted=false are preserved.',
        'The absolute read deadline, bounded payload limits, decoder process-group cleanup, first-error preservation and terminal HOLD path are unchanged.',
    ],
    'scope_limit': 'This is static permission to run the exact data reader; actual 1,093,679,272-byte official archive reading and diagnostics remain to be observed. No original execution result is changed.',
    'elapsed_ns': time.monotonic_ns() - START,
}
raw = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
(OUT / 'report.json').write_bytes(raw)
print(json.dumps({'report': pin(raw), 'reader': pin(Path(__file__).read_bytes()),
                  'status': report['status'], 'elapsed_ns': report['elapsed_ns']}))
