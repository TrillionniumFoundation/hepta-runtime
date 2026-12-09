"""Observe the retained main Rust relation reader at its real open boundary."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import types

SOURCE = Path('<private-path-008>/hia/authoring/main_runtime_composition/read_relation.py')
OUT = Path('<private-path-019>/audit-evidence/runtime/main-relation-capture')
OUT.mkdir(exist_ok=True)
raw = SOURCE.read_bytes()
assert len(raw) == 9355 and hashlib.sha256(raw).hexdigest() == '10297d6c6cf2deebdc1f7b5c5b9692134a34b63ecaf14d3b8f93a036d3cc50fc'
owner = types.ModuleType('retained_main_relation_capture')
owner.__file__ = str(SOURCE)
exec(compile(raw, str(SOURCE), 'exec', dont_inherit=True), owner.__dict__)
child = r'''
from pathlib import Path
import os, sys, types
from unittest.mock import patch
source, root = Path(sys.argv[1]), Path(sys.argv[2])
owner = types.ModuleType('retained_main_relation_capture')
owner.__file__ = str(source)
exec(compile(source.read_bytes(), str(source), 'exec', dont_inherit=True), owner.__dict__)
target = root / 'source'
original = Path.read_bytes
changed = False
def replace_then_open(path):
    global changed
    if path == target and not changed:
        path.unlink()
        os.mkfifo(path, 0o644)
        changed = True
        print('REAL_FIFO_REPLACEMENT_BEFORE_PATH_READ_BYTES', flush=True)
    return original(path)
with patch.object(Path, 'read_bytes', replace_then_open):
    owner.read(root, 'source', {})
assert changed
'''
result = {'schema': 'hepta.runtime.retained-main-relation-fifo-observation.v1',
          'source_path': 'hia/authoring/main_runtime_composition/read_relation.py',
          'source': {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                     'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()},
          'source_changed': False, 'belongs_to_preceding_five_reader_fix': False,
          'current_product_qualified': False}
with tempfile.TemporaryDirectory(prefix='hia-main-reader-open-control-') as directory:
    root = Path(directory).resolve()
    target = root / 'source'
    target.write_bytes(b'complete source bytes')
    target.chmod(0o644)
    assert owner.read(root, 'source', {}) == b'complete source bytes'
    result['unchanged_regular_file'] = 'PASS'
    started = time.monotonic()
    try:
        process = subprocess.run([sys.executable, '-I', '-B', '-c', child, str(SOURCE), str(root)],
                                 capture_output=True, timeout=3)
        result.update(timed_out=False, returncode=process.returncode,
                      stdout=process.stdout.decode(), stderr=process.stderr.decode())
    except subprocess.TimeoutExpired as error:
        result.update(timed_out=True, observer_deadline_seconds=3,
                      stdout=(error.stdout or b'').decode(), stderr=(error.stderr or b'').decode())
    result['elapsed_seconds'] = time.monotonic() - started
    assert 'REAL_FIFO_REPLACEMENT_BEFORE_PATH_READ_BYTES' in result['stdout']
    assert result['timed_out']
assert SOURCE.read_bytes() == raw
(OUT / 'BEFORE.json').write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
print(json.dumps(result, sort_keys=True))
