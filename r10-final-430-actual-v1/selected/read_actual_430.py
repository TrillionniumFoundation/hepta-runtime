"""Independently read original data; never import or execute a project/test."""
from pathlib import Path
import ast
import gzip
import hashlib
import io
import json
import math
import re
import stat
import time
import zipfile

ROOT = Path(__file__).resolve().parent
ZIP_PIN = {'bytes': 1015069, 'sha256': '27298fa1bfcce9319ea80ce017871edcc04ce585bd8edf6b998913db2cfc4e3a',
           'git_blob': '9c76374fc4140472aed4dd1aa4fc210cc85e4607'}
FINAL_COMMIT = '01ab246fa19ce190db2969c1956d425c265bbbcc'
FINAL_TREE = '7a53406da662a96c4849b94ae6ee0c46d293b4ab'
CONTROLLER = '3d9b21843471b969efab76ed643bf27889dea405'
FIELDS = {'st_dev','st_ino','st_mode','st_nlink','st_uid','st_gid','st_size','st_mtime_ns','st_ctime_ns'}
REMOTE_ROOT = '/home/alex/HeptaRuntimeTasks/hia-r10-final-430-source-controls-a0c846c577cc-v1'

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def original_response(path):
    response = json.loads(path.read_bytes())
    assert response.get('isError') is False
    return json.loads(next(item['text'] for item in response['content'] if item['type'] == 'text'))

def tree_hash(entries):
    assert len({entry['path'] for entry in entries}) == len(entries)
    raw = b''.join(entry['mode'].lstrip('0').encode() + b' ' + entry['path'].encode() + b'\0'
        + bytes.fromhex(entry['sha']) for entry in sorted(entries,
        key=lambda item: (item['path'] + ('/' if item['type'] == 'tree' else '')).encode()))
    return hashlib.sha1(b'tree ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()

def ast_methods(source):
    tree = ast.parse(source)
    classes = {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}
    def testcase(name, visited=()):
        assert name not in visited
        for node in classes[name].bases:
            parent = ast.unparse(node)
            if parent in ('unittest.TestCase', 'TestCase'):
                return True
            if parent in classes and testcase(parent, (*visited, name)):
                return True
        return False
    def methods(name, visited=()):
        assert name not in visited
        result = {}
        for node in classes[name].bases:
            parent = ast.unparse(node)
            if parent in classes:
                result.update(methods(parent, (*visited, name)))
        result.update({node.name: node for node in classes[name].body
                       if isinstance(node, ast.FunctionDef) and node.name.startswith('test')})
        return result
    result = {}
    for name in classes:
        if not testcase(name):
            continue
        for method, node in methods(name).items():
            identity = name + '.' + method
            assert identity not in result
            raw = ast.get_source_segment(source, node).encode()
            canonical = ast.dump(node, include_attributes=False).encode()
            result[identity] = {'complete_method': pin(raw), 'AST_sha256': hashlib.sha256(canonical).hexdigest(),
                                'first_line': node.lineno, 'last_line': node.end_lineno}
    return result

def stderr_cases(label, raw, expected):
    text = raw.decode('utf-8', 'strict')
    lines = text.splitlines(keepends=True)
    found, extras = {}, []
    at = 0
    while at < len(lines) and lines[at].startswith('test'):
        match = re.fullmatch(r'(test\w+) \(__main__\.([A-Za-z_]\w*)\.(test\w+)\) \.\.\. (.*)\n', lines[at])
        assert match, (label, lines[at])
        method, name, repeated, outcome = match.groups()
        identity = name + '.' + method
        assert method == repeated and identity in expected and identity not in found
        if outcome == 'ok':
            at += 1
        else:
            assert label == 'filesystem-hex' and identity == 'Controls.test_original_scheduler_private_receipt_and_collect_execute_unchanged'
            prefix = 'HIA_NATIVE_SCHEDULE '
            assert outcome.startswith(prefix) and lines[at + 1].startswith(prefix) and lines[at + 2] == 'ok\n'
            started = json.loads(outcome[len(prefix):])
            ended = json.loads(lines[at + 1][len(prefix):])
            assert started == {'event': 'started', 'name': 'test_filesystem_public.py', 'timeout_seconds': 180}
            assert set(ended) == {'elapsed_seconds','event','exit_code','name','timed_out'}
            assert ended['event'] == 'finished' and ended['exit_code'] == 0
            assert ended['name'] == started['name'] and ended['timed_out'] is False
            assert type(ended['elapsed_seconds']) in (float,int) and math.isfinite(ended['elapsed_seconds'])
            assert 0 <= ended['elapsed_seconds'] <= 180
            extras.append({'case': identity, 'two_original_scheduler_events': [started, ended]})
            at += 3
        found[identity] = {'outcome': 'ok', **expected[identity]}
    tail = ''.join(lines[at:])
    summary = re.fullmatch(r'\n-{70}\nRan (\d+) tests? in ([0-9]+(?:\.[0-9]+)?)s\n\nOK\n', tail)
    assert summary and int(summary[1]) == len(expected)
    assert set(found) == set(expected)
    return found, extras, float(summary[2])

def main():
    started = time.monotonic()
    raw_zip = (ROOT / 'original-controls.zip').read_bytes()
    assert pin(raw_zip) == ZIP_PIN
    files, inventory = {}, []
    with zipfile.ZipFile(io.BytesIO(raw_zip)) as archive:
        infos = archive.infolist()
        assert len(infos) == 57 and len({info.filename for info in infos}) == len(infos)
        for info in infos:
            path = Path(info.filename)
            assert not path.is_absolute() and '..' not in path.parts and not info.is_dir()
            assert not info.flag_bits & 1 and stat.S_ISREG(info.external_attr >> 16)
            raw = archive.read(info)  # zipfile checks the complete member CRC here.
            assert len(raw) == info.file_size
            files[info.filename] = raw
            inventory.append({'path': info.filename, 'CRC32': info.CRC, **pin(raw)})
    assert pin(files['run_final_430.py'])['git_blob'] == CONTROLLER
    assert files['run_final_430.py'] == (ROOT / 'run_final_430.py').read_bytes()
    assert files['input.json.gz'] == (ROOT / 'input.json.gz').read_bytes()
    spec_raw = gzip.decompress(files['input.json.gz'])
    assert spec_raw == (ROOT / 'input.json').read_bytes()
    spec = json.loads(spec_raw)
    runtime = spec['final_runtime']
    assert (runtime['commit'], runtime['tree']) == (FINAL_COMMIT, FINAL_TREE)
    commit = runtime['raw_commit'].encode()
    assert hashlib.sha1(b'commit ' + str(len(commit)).encode() + b'\0' + commit).hexdigest() == FINAL_COMMIT
    assert commit.split(b'\n', 1)[0] == b'tree ' + FINAL_TREE.encode()
    for sha, entries in spec['trees'].items():
        assert tree_hash(entries) == sha
    assert len(spec['trees']) == 24
    rows = {row['path']: row for row in spec['files']}
    retained_rows = {row['path']: row for row in spec['retained_files']}
    assert len(rows) == 211 and len(retained_rows) == 199
    for path, row in rows.items():
        current = FINAL_TREE
        parts = path.split('/')
        for at, name in enumerate(parts):
            entry, = [entry for entry in spec['trees'][current] if entry['path'] == name]
            if at + 1 < len(parts):
                assert entry['type'] == 'tree'
                current = entry['sha']
            else:
                assert entry['type'] == 'blob' and entry['sha'] == row['pin']['git_blob']
                assert entry['mode'] == ('100755' if row['mode'] == 0o755 else '100644')
    snapshots = {}
    for label, selected in (('source', rows), ('retained', retained_rows)):
        before, after = files[label + '-before.json'], files[label + '-after.json']
        assert before == after
        snapshot = json.loads(before)
        assert set(snapshot) == set(selected)
        for path, entry in snapshot.items():
            assert entry['pin'] == selected[path]['pin'] and set(entry['stamp']) == FIELDS
            assert all(type(value) is str and re.fullmatch(r'-?\d+', value) for value in entry['stamp'].values())
            actual = {key: int(value) for key,value in entry['stamp'].items()}
            assert stat.S_ISREG(actual['st_mode']) and stat.S_IMODE(actual['st_mode']) == selected[path]['mode']
            assert actual['st_size'] == entry['pin']['bytes'] and actual['st_nlink'] == 1
        snapshots[label] = {'files': len(snapshot), 'all_raw_bytes_before_after_identical': True,
                            'before': pin(before), 'after': pin(after), 'fields': sorted(FIELDS)}
    report = json.loads(files['report.json'])
    assert report['passed'] is True and report['status'] == 'SOURCE_CONTROLS_PASS'
    assert report['python'].startswith('3.14.') and report['executable'].endswith('python3')
    assert report['original_ci_step_budget_seconds'] == 900
    assert (report['development_absolute_seconds'], report['development_module_seconds'], report['single_cleanup_seconds']) == (300,60,3)
    assert report['final_runtime']['commit'] == FINAL_COMMIT and report['final_runtime']['tree'] == FINAL_TREE
    assert report['all_source_bytes_modes_nine_fields_unchanged'] is True
    assert report['all_199_retained_files_bytes_modes_nine_fields_unchanged'] is True
    assert report['native_or_rust_executed'] is False and report['original_aggregate_13_20_39_business_domains_executed'] is False
    assert report['test_elapsed_seconds'] <= 300 and report['tests_passed'] == 430
    frozen_tests = json.loads((ROOT / 'final-test-sources.json').read_bytes())
    assert len(frozen_tests) == len(report['groups']) == 15
    actual = []
    for source, group in zip(frozen_tests, report['groups']):
        assert source['label'] == group['group']
        assert pin(source['content'].encode()) == source['pin'] == rows[source['path']]['pin']
        methods = ast_methods(source['content'])
        assert len(methods) == source['count'] == group['expected_tests'] == group['tests']
        label = group['group']
        stdout, stderr = files[label + '.stdout'], files[label + '.stderr']
        assert pin(stdout) == group['stdout'] and pin(stderr) == group['stderr']
        owner_raw = files[label + '.owner.json']
        assert json.loads(owner_raw) == group
        assert group['status'] == 'PASS' and group['returncode'] == 0 and group['absolute_deadline_expired'] is False
        assert group['process_group_absent'] is True and group['owner_interrupted'] is None
        assert group['module_budget_seconds'] == 60 and group['cleanup_budget_seconds'] == 3
        assert 0 <= group['child_elapsed_seconds'] <= 60 and 0 <= group['elapsed_seconds'] <= 63
        cleanup = group['cleanup']
        assert cleanup['complete'] is True and cleanup['observed_echild'] is True
        assert cleanup['remaining_children'] == [] and cleanup['errors'] == []
        assert cleanup['cleanup_seconds'] == 3 and 0 <= cleanup['elapsed_seconds'] <= 3
        assert type(group['pid']) is int and group['pid'] > 0 and int(group['start_ticks']) > 0
        assert group['process_group'] == group['pid']
        starts = [event for event in group['owner_events'] if event['kind'] == 'started']
        reaps = [event for event in group['owner_events'] if event['kind'] == 'reaped' and event['pid'] == group['pid']]
        assert len(starts) == len(reaps) == 1 and starts[0]['pid'] == group['pid']
        assert starts[0]['command'] == group['command'] and reaps[0]['returncode'] == 0
        assert group['started_monotonic_ns'] <= starts[0]['at_ns'] <= reaps[0]['at_ns']
        assert group['exit_codes'] == {str(group['pid']): 0}
        cases, scheduler, body_elapsed = stderr_cases(label, stderr, methods)
        actual.append({'group': label, 'tests': len(cases), 'complete_case_outcomes': cases,
            'preserved_scheduler_protocol': scheduler, 'body_elapsed_seconds': body_elapsed,
            'owner_elapsed_seconds': group['elapsed_seconds'], 'cleanup': cleanup,
            'PID': group['pid'], 'start_ticks': group['start_ticks'], 'owner': pin(owner_raw),
            'stdout': pin(stdout), 'stderr': pin(stderr), 'test_source': source['pin']})
    small = original_response(ROOT / 'terminal-report-raw-response.json')
    assert small['truncated'] is False
    originals = {}
    for row in small['files']:
        raw = row['text'].encode()
        assert row['eof'] and len(raw) == row['size'] and hashlib.sha256(raw).hexdigest() == row['sha256']
        originals[row['path']] = raw
    assert originals[REMOTE_ROOT + '/actual/report.json'] == files['report.json']
    terminal_raw = originals[REMOTE_ROOT + '/terminal.json']
    terminal = json.loads(terminal_raw)
    assert terminal['completed_within_budget'] is True and terminal['exit_code'] == 0
    assert terminal['budget_seconds'] == 300 and terminal['elapsed_seconds'] <= 300
    assert terminal['report'] == pin(files['report.json']) and terminal['archive'] == ZIP_PIN
    status = original_response(ROOT / 'process-status-0.json')
    assert status['job_id'] == '1a24326ae98-e37d-ba6c' and status['state'] == 'succeeded'
    assert status['exit_code'] == 0 and status['timed_out'] is False and status['cancelled'] is False
    assert status['output_complete'] is True and status['output_durable'] is True
    assert status['terminal_publication_confirmed'] is True and status['terminal_publication_protocol'] == 1
    process_read = original_response(ROOT / 'process-read-0.json')
    for name in ('stdout','stderr'):
        stream = process_read[name]
        raw = bytes.fromhex(stream['bytes_hex'])
        assert stream['eof'] and stream['offset'] == 0 and len(raw) == stream['next_offset'] == stream['size']
        assert raw == stream['text'].encode()
        (ROOT / ('actual-process.' + name)).write_bytes(raw)
    assert process_read['stderr']['size'] == 0
    last = json.loads(process_read['stdout']['text'].splitlines()[-1])
    assert last == {'passed': True, 'tests_passed': 430, 'report': pin(files['report.json']), 'archive': ZIP_PIN}
    owner_identity = json.loads(files['owner-source-identity.json'])
    final_owner = rows['.github/scripts/hia_native_prepare.py']['content'].encode()
    assert owner_identity['actual_whole_source'] == pin(final_owner)
    assert owner_identity['reference_whole_source'] == retained_rows['.github/scripts/hia_native_prepare.py']['pin']
    tree = ast.parse(final_owner)
    text = final_owner.decode()
    nodes = {node.name: node for node in tree.body if isinstance(node, (ast.ClassDef, ast.FunctionDef))}
    for name in ('require','proc_table','Owner'):
        assert pin(ast.get_source_segment(text,nodes[name]).encode()) == owner_identity['unchanged_complete_definitions'][name]
    owner_methods = {node.name:node for node in nodes['Owner'].body if isinstance(node,ast.FunctionDef)}
    assert len(owner_methods) == 8 and set(owner_methods) == set(owner_identity['actual_compiled_methods'])
    for name,node in owner_methods.items():
        measured = owner_identity['actual_compiled_methods'][name]
        assert measured['filename'] == REMOTE_ROOT + '/source/.github/scripts/hia_native_prepare.py'
        assert measured['first_line'] == node.lineno
        assert all(re.fullmatch(r'[0-9a-f]{64}', measured[key]) for key in ('bytecode_sha256','line_table_sha256','exception_table_sha256'))
    wanted = {'report.json','owner-source-identity.json','source-before.json','source-after.json',
        'retained-before.json','retained-after.json','run_final_430.py','input.json.gz',
        'evidence/synthetic-complete-receipt.json',*[f'evidence/actual-mutator-{i}.json' for i in range(3)]}
    wanted.update(label + '.' + suffix for label in (group['group'] for group in report['groups'])
                  for suffix in ('stdout','stderr','owner.json'))
    assert set(files) == wanted
    result = {'schema':'hia.r10.final430.independent-complete-readback.v1','status':'SOURCE_CONTROLS_GO',
        'reader_scope':'pure data / AST only; no tests, product imports, native or Rust execution',
        'job_id':status['job_id'],'Runtime_commit':FINAL_COMMIT,'Runtime_tree':FINAL_TREE,
        'python':report['python'],'zip':ZIP_PIN,'member_count':len(files),
        'decoded_bytes':sum(len(raw) for raw in files.values()),'complete_member_inventory':inventory,
        'complete_raw_430_test_IDs_and_AST_match':True,'groups':actual,'tests':sum(row['tests'] for row in actual),
        'snapshot_readbacks':snapshots,'git_trees_rehashed':24,'selected_git_bound_files':211,
        'actual_report':pin(files['report.json']),'actual_terminal':pin(terminal_raw),
        'actual_terminal_elapsed_seconds':terminal['elapsed_seconds'],'source_control_elapsed_seconds':report['test_elapsed_seconds'],
        'original_ci_step_budget_seconds':900,'development_total_seconds':300,'each_module_seconds':60,'single_cleanup_seconds':3,
        'owner_all_eight_source_definitions_and_actual_positions_confirmed':True,
        'compiled_code_hashes':'actual Python3.14 owner receipt retained; not recomputed with the reader Python interpreter',
        'all_original_business_native_cold_install_qualifications_inferred':False,
        'prior_failures_preserved':True,'reader_elapsed_seconds':time.monotonic()-started}
    (ROOT / 'actual-terminal.json').write_bytes(terminal_raw)
    output = (json.dumps(result,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    (ROOT / 'independent-complete-readback.json').write_bytes(output)
    print(json.dumps({'status':result['status'],'tests':result['tests'],'members':len(files),
        'decoded_bytes':result['decoded_bytes'],'elapsed':result['actual_terminal_elapsed_seconds'],'reader_elapsed':result['reader_elapsed_seconds'],
        'readback_report':pin(output),'original_report':pin(files['report.json']),'terminal':pin(terminal_raw)}))

if __name__ == '__main__':
    main()
