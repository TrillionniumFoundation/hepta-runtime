#!/usr/bin/env python3
"""Verify retained target23 receipts and logs; never execute the model or tests."""
import argparse
import hashlib
import json
import re
import stat
import zipfile
from pathlib import Path, PurePosixPath

ARCHIVE_SHA = '40f5eb6c23a9c2be69ff28b593549bdb32ed14c31cec50eef09685ccb1cf2303'
RESULT_SHA = '2d34b02b46692e50345fc3ad26183a1b8cadb97d2fafcabee1bfdc9370c4d8f4'
SEAL_SHA = '5e8e7e5b4f3bf61345ea00cf061369a4ac4cbb5a548a3d7811e6d4ef9012aa4c'
IMPL = '711deab7dcbec77a1a750d7b28c5b074aad649e0'
TREE = 'f7d2998344340c596d44c984496e4340ee52ac50'
PARENT = '9a41e9b710b753616d2966edc8cc42b876db4561'
SOURCE = 'c6e41dde28bf828823ee10dca7d09a13af836209'
PREPUB = '2d63ae3a5834bfc3dc53eaad736b1c69e4bd05d3'


def need(ok, label):
    if not ok:
        raise ValueError(label)


def identity(body):
    return {'bytes': len(body), 'sha256': hashlib.sha256(body).hexdigest()}


def audit(root):
    root = root.resolve(strict=True)
    archive = (root / 'TARGET23_ORIGINALS.zip').read_bytes()
    need(identity(archive) == {'bytes': 199826, 'sha256': ARCHIVE_SHA}, 'whole export archive')
    contents = {}
    with zipfile.ZipFile(root / 'TARGET23_ORIGINALS.zip') as z:
        entries = z.infolist()
        need(len(entries) == 113, 'exact original archive member count')
        for entry in entries:
            p = PurePosixPath(entry.filename)
            need(not p.is_absolute() and '..' not in p.parts and str(p) == entry.filename, 'safe relative member')
            need(stat.S_ISREG(entry.external_attr >> 16), 'regular original member')
            need(entry.filename not in contents, 'unique original member')
            body = z.read(entry)
            need(body == (root / 'originals' / entry.filename).read_bytes(), 'unmodified extracted original')
            contents[entry.filename] = body
    manifest = json.loads(contents['MANIFEST.json'])
    need(manifest['file_count'] == 112 and len(manifest['files']) == 112, 'original manifest count')
    need(manifest['contains_model_data'] is False, 'public log package scope')
    need({r['path'] for r in manifest['files']} == set(contents) - {'MANIFEST.json'}, 'complete original member set')
    for row in manifest['files']:
        need(identity(contents[row['path']]) == {k: row[k] for k in ('bytes', 'sha256')}, 'every original file identity')
    need(sum(r['bytes'] for r in manifest['files']) == manifest['file_bytes'] == 1008005, 'original file byte sum')
    need(sum(map(len, contents.values())) == 1021934, 'archive uncompressed byte sum')
    need(identity(contents['RESULTS.json']) == {'bytes': 36959, 'sha256': RESULT_SHA}, 'original result identity')
    result = json.loads(contents['RESULTS.json'])
    completion = json.loads(contents['COMPLETE.json'])
    need(completion['result']['sha256'] == RESULT_SHA and completion['result']['bytes'] == 36959, 'completion result binding')
    need(result['complete'] is True and completion['complete'] is True, 'actual completed run')
    need(result['status'] == 'PASS_TARGET23_ONLY_NOT_FULL_CI', 'limited qualification status')
    for key in ('full_CI_19_gate_pass_claimed', 'copied_target_cache', 'old_executable_substitution', 'is_full_c6_tree', 'is_git_checkout', 'live_service_changes', 'source_profile_changes'):
        need(result[key] is False, 'scope exclusion: ' + key)
    need(result['all_descendants_reaped'] is True and completion['all_descendants_reaped'] is True, 'complete descendant reaping')
    need(result['errors'] == [] and result['finish_errors'] == [] and result['test_retries'] == 0 and result['model_calls'] == 0, 'no hidden retry or model evaluation')
    need(result['source_commit'] == SOURCE and result['source_prepublication_commit'] == PREPUB, 'source provenance')
    need(result['target_tests_required'] == result['target_tests_passed'] == 23, 'exact test count')
    seal_raw = contents['controls/SEAL.json']
    need(identity(seal_raw) == {'bytes': 906, 'sha256': SEAL_SHA}, 'frozen control seal')
    seal = json.loads(seal_raw)
    for name, wanted in seal['files'].items():
        need(identity((root / 'controls' / name).read_bytes()) == wanted, 'sealed control ' + name)
    plan = json.loads((root / 'controls/PREPARE_PLAN.original.json').read_bytes())
    order = plan['test_order']
    required = order['new_scripted_future_tests'] + order['new_ordinary_stdin_tests'] + order['existing_postspawn_tests'] + [order['original_parent_test']]
    need(len(required) == len(set(required)) == 23, 'frozen distinct target order')
    need(result['original_parent_fixture_order'] == plan['parent_fixture_order'] and len(plan['parent_fixture_order']) == 44, 'original parent fixtures unchanged')
    inventory = json.loads(contents['LIBTEST_INVENTORY_PARSED.json'])
    need(inventory['actual_total_names'] == len(inventory['names']) == 2827, 'library inventory denominator')
    need(type(inventory['required_present_once']) is int and inventory['required_present_once'] == 23 and inventory['required_names'] == required, 'frozen target inventory')
    need(all(inventory['names'].count(name) == 1 for name in required), 'actual targets registered exactly once')
    labels = ['FORMAT_CHECK', 'CARGO_CHECK', 'BUILD_LIBTEST', 'LIBTEST_INVENTORY'] + [f'EXACT_{i:02}' for i in range(1, 24)]
    need([r['label'] for r in result['runs']] == labels, 'all 27 commands in frozen order')
    for row in result['runs']:
        label = row['label']
        need(row == json.loads(contents[label + '.json']), 'unaltered command receipt')
        started = json.loads(contents[label + '.STARTED.json'])
        need(started['argv'] == row['argv'], 'started command bound to completed command')
        need(row['returncode'] == 0 and row['errors'] == [], 'successful command')
        need(all(row[k] is True for k in ('descendants_reaped', 'direct_child_reaped', 'launch_returned', 'log_files_closed')), 'command lifecycle')
        for stream in ('stdout', 'stderr'):
            body = contents['logs/' + label + '.' + stream]
            need(identity(body) == {k: row[stream][k] for k in ('bytes', 'sha256')}, 'complete command log')
        if label.startswith('EXACT_'):
            i = int(label[6:]) - 1
            need(row['argv'][1:] == ['--exact', required[i], '--nocapture', '--test-threads=1'], 'one exact frozen test')
            text = contents['logs/' + label + '.stdout'].decode()
            need(re.search(r'test result: ok\. 1 passed; 0 failed; 0 ignored;', text), 'actual one-pass no-ignore result')
    need(result['source_before'] == result['source_after'] == {'bytes': 17416700, 'files': 756, 'full_tree_claimed': False, 'is_git_checkout': False}, 'complete compiled subset unchanged')
    need([x['label'] for x in result['source_checks']] == labels, 'before/after checks for every command')
    for row in result['source_checks']:
        need(row['before'] == row['after'] == result['source_before'], 'source boundary unchanged')
        need(row['resources']['available_memory_bytes'] >= 8589934592 and row['resources']['free_disk_bytes'] >= 4294967296, 'original local profile resource gate')
    cgroup = result['cgroup_after']
    need(cgroup['memory_max_bytes'] == cgroup['memory_peak_bytes'] == 6442450944, 'six-GiB cap reached and retained')
    need(cgroup['memory_events']['max'] == 1464, 'memory pressure recorded')
    need(all(cgroup['memory_events'][k] == 0 for k in ('oom', 'oom_kill', 'oom_group_kill')), 'no OOM events')
    publication = json.loads((root / 'IMPLEMENTATION_BINDING.json').read_bytes())
    need(publication['implementation_commit'] == IMPL and publication['implementation_tree'] == TREE and publication['implementation_parent'] == PARENT, 'published three-file integration')
    need(publication['full_implementation_commit_ci_qualified'] is False, 'do not rebrand the subset as full-commit CI')
    actual = {x['path']: {k: x[k] for k in ('bytes', 'sha256')} for x in result['source_bindings']['formatted_overlays']}
    published = {x['path']: {k: x[k] for k in ('bytes', 'sha256')} for x in publication['three_files']}
    need(actual == published and len(actual) == 3, 'executed source bytes equal published implementation bytes')
    terminal = json.loads((root / 'evidence/qualification.terminal.json').read_bytes())
    need(terminal['job_id'] == '1a282f5014a-774e-e67' and terminal['state'] == 'succeeded' and terminal['exit_code'] == 0, 'authoritative H terminal state')
    need(terminal['output_complete'] is True and terminal['output_durable'] is True and terminal['terminal_publication_confirmed'] is True, 'durable original logs')
    return {'schema': 'wsp22-p1-target23-receipt-audit.v1', 'status': 'PASS_RETAINED_RECEIPTS_ONLY', 'archive_sha256': ARCHIVE_SHA, 'result_sha256': RESULT_SHA, 'implementation_commit': IMPL, 'original_members_verified': 113, 'complete_command_logs_verified': 54, 'commands': 27, 'exact_tests': 23, 'models_or_tests_executed_by_auditor': 0, 'full_CI_19_gate_pass_claimed': False, 'peak_memory_bytes': cgroup['memory_peak_bytes'], 'memory_max_events': cgroup['memory_events']['max'], 'oom_events': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', nargs='?', type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    print(json.dumps(audit(args.root), sort_keys=True, indent=2))
