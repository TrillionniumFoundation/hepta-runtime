#!/usr/bin/env python3
"""Load each original suite unchanged and retain import-time source-read evidence."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path('<private-path-008>')
AREA = Path('<private-path-019>/audit-evidence/runtime/archive-controls-inputs')
manifest = json.loads((AREA / 'STATIC_DEPENDENCY_CANDIDATE.json').read_text())
probe = r'''
import json, os, pathlib, runpy, sys, traceback
source = pathlib.Path(sys.argv[1]).resolve()
script = pathlib.Path(sys.argv[2]).resolve()
events = []
def audit(event, args):
    if event == 'open' and args and isinstance(args[0], (str, bytes)):
        raw = os.fsdecode(args[0])
        path = pathlib.Path(raw)
        if not path.is_absolute(): path = pathlib.Path.cwd() / path
        if path.is_relative_to(source):
            events.append({'path': str(path.relative_to(source)), 'mode': str(args[1]), 'flags': args[2]})
sys.addaudithook(audit)
error = None
try:
    runpy.run_path(str(script), run_name='hia_original_suite_import_probe')
except BaseException:
    error = traceback.format_exc()
print(json.dumps({'schema': 'hepta.runtime.original-suite-import-probe.v1',
                  'script': str(script.relative_to(source)), 'source_read_events': events,
                  'original_suite_body_modified': False, 'tests_executed': False,
                  'error': error, 'status': 'PASS' if error is None else 'FAIL'}, sort_keys=True))
raise SystemExit(0 if error is None else 1)
'''
records = []
for index, name in enumerate(manifest['seed_suites']):
    started = time.monotonic()
    command = [sys.executable, '-I', '-B', '-c', probe, str(ROOT / 'hia'), str(ROOT / 'hia' / name)]
    child = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=240)
    stdout, stderr = AREA / ('import-%02d.stdout' % index), AREA / ('import-%02d.stderr' % index)
    stdout.write_bytes(child.stdout)
    stderr.write_bytes(child.stderr)
    record = {'suite': name, 'returncode': child.returncode, 'elapsed_seconds': time.monotonic() - started,
              'stdout': {'path': stdout.name, 'bytes': len(child.stdout), 'sha256': hashlib.sha256(child.stdout).hexdigest()},
              'stderr': {'path': stderr.name, 'bytes': len(child.stderr), 'sha256': hashlib.sha256(child.stderr).hexdigest()}}
    try:
        record['observation'] = json.loads(child.stdout)
    except ValueError:
        record['observation'] = {'status': 'UNPARSEABLE', 'stdout': child.stdout.decode(errors='replace')}
    records.append(record)
    print(json.dumps({'suite': name, 'returncode': child.returncode,
                      'elapsed_seconds': record['elapsed_seconds'],
                      'error': record['observation'].get('error')}, sort_keys=True), flush=True)
report = {'schema': 'hepta.runtime.inherited-archive-original-import-probes.v1',
          'parent_commit': manifest['parent_commit'], 'python': sys.version,
          'source_extension': 'RESTORED_INPUTS.json', 'records': records,
          'all_original_suites_loaded': all(row['returncode'] == 0 for row in records),
          'original_test_bodies_executed': False, 'original_inherited_job_budget_executed': False,
          'current_product_qualified': False}
(AREA / 'IMPORT_PROBES.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
raise SystemExit(0 if report['all_original_suites_loaded'] else 1)
