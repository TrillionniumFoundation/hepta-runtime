"""Create one isolated source namespace, then enter the reviewed owner in-process."""
from pathlib import Path, PurePosixPath
import hashlib
import json
import os
import resource
import runpy
import sys
import time

started = time.monotonic()
prefix = Path('/home/qq/.local/state/hepta-compute')
origin = prefix/'wsp-20a6-clearance-build-v1/source'
root = prefix/'wsp-20a6-clearance-build-v3'
plan_raw = (prefix/'wsp-20a6-clearance-build-v3.BUILD_PLAN_v3.json').read_bytes()
assert len(sys.argv) == 2 and len(sys.argv[1]) == 64
assert hashlib.sha256(plan_raw).hexdigest() == sys.argv[1]
plan = json.loads(plan_raw)
assert plan['status'] == 'FROZEN_AFTER_INDEPENDENT_REVIEW'
assert plan['remote_root'] == str(root)
assert plan['source_manifest_sha256'] == 'f28c41e0de0d46302a6fce4f76afa451cabd2d268a0ede28a7e1f72353c983d2'
owner_raw = (prefix/'wsp-20a6-clearance-build-v3.qualify_build_v3.py').read_bytes()
assert len(owner_raw) == 23870
assert hashlib.sha256(owner_raw).hexdigest() == plan['runner_sha256'] == 'aed224abe3c6556ca90a4fa3bce5eeeab584e5acb6865e56011abf0925ebb747'
manifest_raw = (origin/'SOURCE_FILES.json').read_bytes()
assert hashlib.sha256(manifest_raw).hexdigest() == plan['source_manifest_sha256']
files = json.loads(manifest_raw)['files']
assert len(files) == 120
expected = set(files) | {'SOURCE_FILES.json'}
assert {str(p.relative_to(origin)) for p in origin.rglob('*') if p.is_file()} == expected
assert not root.exists()
root.mkdir(mode=0o700)


def write_once(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as file:
        assert file.write(data) == len(data)
        file.flush()
        os.fsync(file.fileno())
    assert path.read_bytes() == data


copied = 0
for relative in sorted(expected):
    part = PurePosixPath(relative)
    assert not part.is_absolute() and all(x not in ('.', '..', '') for x in part.parts)
    source = origin.joinpath(*part.parts)
    assert not source.is_symlink()
    data = source.read_bytes()
    if relative == 'SOURCE_FILES.json':
        assert data == manifest_raw
    else:
        pin = files[relative]
        assert len(data) == pin['bytes'] and hashlib.sha256(data).hexdigest() == pin['sha256']
    write_once(root/'source'/relative, data)
    copied += len(data)
write_once(root/'BUILD_PLAN_v3.json', plan_raw)
write_once(root/'qualify_build_v3.py', owner_raw)
usage = resource.getrusage(resource.RUSAGE_SELF)
receipt = {
    'schema': 'hepta.clearance.source-copy-before-owner.v3',
    'source_files': len(expected),
    'source_bytes': copied,
    'source_manifest_sha256': plan['source_manifest_sha256'],
    'native_named_manifest_sha256': plan['native_named_manifest_sha256'],
    'pre_owner_main_wall_seconds': time.monotonic()-started,
    'whole_process_cpu_at_owner_handoff': usage.ru_utime+usage.ru_stime,
    'scope': 'Source copy in the same process before owner main. Entire CPU is already included in owner whole-process CPU; do not add twice. This preparation wall is separately measured; owner main wall begins after handoff. No child, Cargo or science call.',
}
write_once(root/'SOURCE_COPY_RECEIPT.json', (json.dumps(receipt, sort_keys=True)+'\n').encode())
print(json.dumps(receipt, sort_keys=True), flush=True)
sys.argv = [str(root/'qualify_build_v3.py'), str(root)]
runpy.run_path(str(root/'qualify_build_v3.py'), run_name='__main__')
