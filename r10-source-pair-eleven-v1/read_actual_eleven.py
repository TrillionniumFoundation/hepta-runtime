"""Read the complete eleven-control evidence without running project code."""
import ast
import base64
import hashlib
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parent


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def tool(name):
    value = json.loads((ROOT / 'actual-eleven' / name).read_bytes())
    assert not value.get('isError')
    return value.get('structuredContent') or json.loads(value['content'][0]['text'])


def main():
    report_raw = (ROOT / 'actual-eleven/report.json').read_bytes()
    report = json.loads(report_raw)
    info = tool('report-file-info.json')
    readback = tool('report-file-read.json')
    assert base64.b64decode(readback['data_base64'], validate=True) == report_raw
    assert pin(report_raw) == {'bytes': info['size'], 'sha256': info['sha256'],
                              'git_blob': '8cf7c7e17c915253cf521203738efb44d6d54f65'}
    assert readback['version'] == info['version']
    assert readback['offset'] == 0 and readback['eof'] and readback['next_offset'] == len(report_raw)
    terminal = tool('terminal-status.json')
    assert terminal['state'] == 'succeeded' and terminal['exit_code'] == 0
    assert not terminal['timed_out'] and not terminal['cancelled']
    assert terminal['output_complete'] and terminal['output_durable']
    outer = tool('terminal-read.json')
    for suffix in ('stdout', 'stderr'):
        stream = outer[suffix]
        assert bytes.fromhex(stream['bytes_hex']) == stream['text'].encode()
        assert stream['offset'] == 0 and stream['eof']
        assert stream['next_offset'] == stream['size'] == terminal['log_bytes'][suffix]['stored']
    assert outer['stderr']['size'] == 0
    assert json.loads(outer['stdout']['text'])['receipt'] == pin(report_raw)
    inputs = json.loads((ROOT / 'source-pair-control-inputs.json').read_bytes())
    source = {}
    for row in inputs['files']:
        raw = base64.b64decode(row['base64'], validate=True)
        assert pin(raw) == row['pin']
        source[row['name']] = raw
        assert {key: report['source_before'][row['name']][key] for key in row['pin']} == row['pin']
    assert len(source) == 3 and report['source_before'] == report['source_after']
    assert all(len(row['stat']) == 9 for row in report['source_before'].values())
    actual_owner = report['actual_original_owner']
    assert actual_owner['whole_source'] == pin(source['hia_native_prepare.py'])
    text = source['hia_native_prepare.py'].decode()
    definitions = {node.name: node for node in ast.parse(text).body
                   if isinstance(node, (ast.ClassDef, ast.FunctionDef))}
    for name, field in [('Owner', 'class_source_sha256'), ('proc_table', 'proc_table_source_sha256'),
                        ('require', 'require_source_sha256')]:
        assert hashlib.sha256(ast.get_source_segment(text, definitions[name]).encode()).hexdigest() == actual_owner[field]
    owner_methods = [node.name for node in definitions['Owner'].body if isinstance(node, ast.FunctionDef)]
    assert len(owner_methods) == 8 and set(owner_methods) == set(actual_owner['methods'])
    test_source = ast.parse(source['test_hia_native_prepare_source_pair.py'])
    tests = [node.name for node in ast.walk(test_source) if isinstance(node, ast.FunctionDef)
             and node.name.startswith('test_')]
    assert len(tests) == len(set(tests)) == 11
    for suffix in ('stdout', 'stderr'):
        raw = (ROOT / 'actual-eleven' / ('source-pair-controls.' + suffix)).read_bytes()
        row = report['streams'][suffix]
        block = tool(suffix + '-read.json')
        assert base64.b64decode(block['data_base64'], validate=True) == raw
        assert pin(raw) == {key: row[key] for key in ('bytes', 'sha256', 'git_blob')}
        assert block['offset'] == 0 and block['eof'] and block['next_offset'] == len(raw)
        assert block['version'] == ':'.join(str(row['stat'][index]) for index in (0, 1, 6, 7, 8))
    stderr = (ROOT / 'actual-eleven/source-pair-controls.stderr').read_text()
    actual_tests = re.findall(r'^(test_\w+) \(__main__\.SourcePairOwnershipTests\.\1\) \.\.\. ok$', stderr, re.MULTILINE)
    assert sorted(actual_tests) == sorted(tests)
    assert '\nRan 11 tests in ' in stderr and stderr.endswith('\nOK\n')
    assert not re.search(r'\b(?:skipped|FAIL|ERROR)\b', stderr)
    cleanup = report['cleanup']
    assert cleanup['complete'] and cleanup['observed_echild']
    assert cleanup['remaining_children'] == [] and cleanup['errors'] == []
    assert cleanup['cleanup_seconds'] == 3 and cleanup['elapsed_seconds'] <= 3
    assert report['qualification_seconds'] == 60 and report['child_seconds'] <= 60
    assert report['child']['returncode'] == 0 and report['child']['start_ticks'] > 0
    assert report['source_complete_bytes_and_nine_stamps_unchanged']
    assert report['status'] == 'SOURCE_PAIR_ELEVEN_CONTROLS_PASS'
    assert report['original_native_or_whole_runtime_qualification'] is False
    return {'schema': 'hepta.runtime.source-pair-eleven.independent-readback.v1',
            'complete_report': pin(report_raw), 'all_eleven_actual_ids_passed': actual_tests,
            'complete_source_pins': {name: pin(raw) for name, raw in source.items()},
            'complete_source_bytes_and_nine_stamps_unchanged': True,
            'retained_pid_start_reap_echild_empty': True, 'qualification_seconds': 60,
            'actual_child_seconds': report['child_seconds'], 'cleanup': cleanup,
            'actual_python': report['python'], 'native_or_whole_workflow_qualified': False}


if __name__ == '__main__':
    print(json.dumps(main(), indent=2, sort_keys=True))
