#!/usr/bin/env python3
"""Capture assertion regression evidence; this is not the 300-second CI gate."""
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import time

ROOT = Path('<private-path-008>')
OUT = Path('<private-path-019>/audit-evidence/runtime/metadata-preflight')
PARENT = '4b643a9068eca04bbc34a8b6088c6e4f785cbed4'
OUT.mkdir(parents=True, exist_ok=True)

def git(*args):
    return subprocess.check_output(['git', '-C', str(ROOT), *args])

assert git('rev-parse', 'HEAD').decode().strip() == PARENT
changed = git('diff', '--name-only', '-z').decode().rstrip('\0').split('\0')
assert len(changed) == 7, changed
assert not git('ls-files', '--others', '--exclude-standard')

def manifest():
    result = []
    for name in changed:
        path = ROOT / name
        raw = path.read_bytes()
        result.append({'path': name, 'bytes': len(raw), 'mode': oct(path.stat().st_mode & 0o777),
                       'sha256': hashlib.sha256(raw).hexdigest(),
                       'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()})
    return result

before = manifest()
(OUT / 'source.patch').write_bytes(git('diff', '--binary', '--full-index'))
with tarfile.open(OUT / 'source-seven-files.tar.gz', 'w:gz') as archive:
    for name in changed:
        archive.add(ROOT / name, arcname=name, recursive=False)

receipt = {
    'schema': 'hepta.runtime.source-metadata-preflight-assertion-regressions.v1',
    'parent_commit': PARENT,
    'parent_tree': git('rev-parse', 'HEAD^{tree}').decode().strip(),
    'root': str(ROOT), 'python': sys.version, 'python_executable': sys.executable,
    'platform': platform.platform(), 'source_before': before,
    'original_archive_controls_job_deadline_seconds': 300,
    'claims_original_archive_controls_job_executed': False,
    'claims_original_archive_controls_job_deadline_passed': False,
    'claims_pinned_python_3_14_4_validation': False,
    'claims_current_public_build_validation': False,
    'claims_native_cold_validation': False,
    'current_product_qualified': False,
    'gates': [],
}
capture_raw = (OUT / 'source-capture.log').read_bytes()
capture_text = capture_raw.decode()
capture_summary = re.search(r'Ran (\d+) tests? in ([0-9.]+)s', capture_text)
assert capture_summary and int(capture_summary[1]) == 15 and re.search(r'\nOK\s*$', capture_text)
assert all({key: source[key] for key in ('bytes', 'sha256', 'git_blob')} ==
           json.loads((OUT / 'REGENERATION.json').read_bytes())['generated'][source['path'][len('hia/'):]]
           for source in before)
receipt['gates'].append({'name': 'source-capture', 'command': [sys.executable, '-B', 'hia/tests/test_hia_source_capture.py', '-v'],
    'cwd': str(ROOT), 'returncode': 0, 'test_count': 15, 'unittest_seconds': float(capture_summary[2]),
    'log': 'source-capture.log', 'log_bytes': len(capture_raw), 'log_sha256': hashlib.sha256(capture_raw).hexdigest(),
    'terminal_result': 'OK', 'whole_wall_time_not_captured': True})
commands = [
    ('current', [sys.executable, '-I', '-B', '-m', 'unittest', 'discover', '-s', 'hia/tests', '-p', 'test_hia_current_*.py', '-v']),
    ('original-prepare-assertions', [sys.executable, '-I', '-B', 'hia/.github/scripts/test_hia_native_prepare.py', '-v']),
]

for name, command in commands:
    print('START', name, flush=True)
    started = time.monotonic()
    log_path = OUT / (name + '.log')
    with log_path.open('wb') as log:
        child = subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    raw = log_path.read_bytes()
    text = raw.decode(errors='replace')
    summary = re.search(r'Ran (\d+) tests? in ([0-9.]+)s', text)
    gate = {
        'name': name, 'command': command, 'cwd': str(ROOT), 'returncode': child.returncode,
        'observed_wall_seconds': time.monotonic() - started,
        'test_count': int(summary[1]) if summary else None,
        'unittest_seconds': float(summary[2]) if summary else None,
        'log': log_path.name, 'log_bytes': len(raw),
        'log_sha256': hashlib.sha256(raw).hexdigest(),
        'terminal_result': 'OK' if re.search(r'\nOK\s*$', text) else 'FAIL',
    }
    receipt['gates'].append(gate)
    receipt['source_after'] = manifest()
    receipt['source_unchanged_after_gate'] = receipt['source_after'] == before
    (OUT / 'ASSERTION_GATES.json').write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
    print(json.dumps(gate, sort_keys=True), flush=True)
    if child.returncode or not receipt['source_unchanged_after_gate']:
        raise SystemExit(1)

receipt['all_assertion_gates_returned_zero'] = True
receipt['total_tests'] = sum(g['test_count'] for g in receipt['gates'])
(OUT / 'ASSERTION_GATES.json').write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
print('ASSERTION_REGRESSION_COMPLETE', receipt['total_tests'], flush=True)
