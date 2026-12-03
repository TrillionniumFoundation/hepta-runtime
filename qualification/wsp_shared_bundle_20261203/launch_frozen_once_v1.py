"""Create-only verified source staging followed by the frozen owner in this process."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import resource
import runpy
import sys
import time
import zipfile

sys.dont_write_bytecode = True
started = time.monotonic()
root = Path('/home/qq/.local/state/hepta-compute/wsp-20a6-shared-bundle-actual-v1')
archive = root / 'SHARED_ACTUAL_FROZEN_v1.zip'
raw = archive.read_bytes()
assert len(raw) == 520289
assert hashlib.sha256(raw).hexdigest() == '439c3b198b998204734cc13252d7e267b97f9ff856cc4cc0da309a17765154d6'
source = root / 'source' / 'actual'
source.mkdir(parents=True, exist_ok=False)
with zipfile.ZipFile(archive) as z:
    names = z.namelist()
    assert len(names) == len(set(names)) == 16
    assert all(not PurePosixPath(n).is_absolute() and '..' not in PurePosixPath(n).parts for n in names)
    assert all(not i.is_dir() and (i.external_attr >> 16) & 0o170000 != 0o120000 for i in z.infolist())
    manifest_raw = z.read('FROZEN_PACKAGE_MEMBERS.json')
    manifest = json.loads(manifest_raw)
    assert set(names) == set(manifest) | {'FROZEN_PACKAGE_MEMBERS.json'}
    assert sum(i.file_size for i in z.infolist()) <= 2 * 1024 * 1024
    for name in names:
        content = z.read(name)
        if name in manifest:
            assert {'bytes': len(content), 'sha256': hashlib.sha256(content).hexdigest()} == manifest[name]
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as f:
            assert f.write(content) == len(content)
            f.flush()
            os.fsync(f.fileno())
        assert path.read_bytes() == content
protocol = source / 'PROTOCOL_FROZEN.json'
protocol_sha = '798f09bd9ec5c92d005bfc1defe05e844936321e66663fb570472152b1c717ab'
assert hashlib.sha256(protocol.read_bytes()).hexdigest() == protocol_sha
p = json.loads(protocol.read_bytes())
assert p['status'] == 'FROZEN_AFTER_INDEPENDENT_REVIEW'
usage = resource.getrusage(resource.RUSAGE_SELF)
receipt = {'status': 'PASS_CREATE_ONLY_SOURCE_STAGING', 'archive_bytes': len(raw),
           'archive_sha256': hashlib.sha256(raw).hexdigest(), 'members': len(names),
           'source_directory': str(source), 'protocol_sha256': protocol_sha,
           'whole_process_cpu_at_handoff': usage.ru_utime + usage.ru_stime,
           'staging_main_wall_seconds': time.monotonic() - started,
           'staging_CPU_is_included_in_same_process_owner_total_do_not_add_twice': True,
           'staging_wall_precedes_owner_main_and_is_separately_reported': True,
           'science_calls_before_handoff': 0}
with (root / 'SOURCE_STAGING_RESULT.json').open('xb') as f:
    f.write((json.dumps(receipt, sort_keys=True, indent=2) + '\n').encode())
    f.flush()
    os.fsync(f.fileno())
print(json.dumps(receipt, sort_keys=True), flush=True)
sys.argv = [str(source / 'qualify_once_v1.py'), '--protocol', str(protocol),
            '--protocol-sha256', protocol_sha, '--native', p['native_binary_path'],
            '--checker', p['checker_binary_path'], '--output', p['output_directory']]
runpy.run_path(str(source / 'qualify_once_v1.py'), run_name='__main__')
