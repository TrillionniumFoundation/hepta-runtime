"""Create one private source namespace, then run the bounded owner in-process."""
from pathlib import Path, PurePosixPath
import hashlib
import io
import json
import os
import resource
import runpy
import sys
import time
import zipfile

started = time.monotonic()
prefix = Path('/home/qq/.local/state/hepta-compute')
root = prefix/'wsp-20a6-shared-bundle-build-v2'
plan_raw = (prefix/'wsp-20a6-shared-bundle-build-v2.BUILD_PLAN_v2.json').read_bytes()
assert len(sys.argv) == 2 and len(sys.argv[1]) == 64
assert hashlib.sha256(plan_raw).hexdigest() == sys.argv[1]
plan = json.loads(plan_raw)
assert plan['status'] == 'FROZEN_AFTER_INDEPENDENT_REVIEW'
assert plan['remote_root'] == str(root)
assert plan['source_manifest_sha256'] == '5f8079ad0ec8b19e16445e5a2750d30de72d9332ef9d34f3267eda82399c26a4'
owner_raw = (prefix/'wsp-20a6-shared-bundle-build-v2.qualify_build_v2.py').read_bytes()
assert len(owner_raw) == 22742
assert hashlib.sha256(owner_raw).hexdigest() == plan['runner_sha256'] == '927946bc820d2d172cabce2e782e80dba7bdbbd3f93631def58b72add0beea37'
archive_raw = (prefix/'wsp-20a6-shared-bundle-build-v2.SOURCE.zip').read_bytes()
pin = plan['source_archive']
assert len(archive_raw) == pin['bytes'] == 459797
assert hashlib.sha256(archive_raw).hexdigest() == pin['sha256'] == 'aba308dbc2ff01eb3ee8e2bfad8cd5720b08188e6eb4849e79e6404548b41d33'
archive = zipfile.ZipFile(io.BytesIO(archive_raw))
infos = archive.infolist()
assert len(infos) == len({item.filename for item in infos}) == pin['members'] == 138
assert sum(item.file_size for item in infos) == pin['complete_uncompressed_bytes'] == 1346193
assert all(not item.is_dir() and 0 <= item.file_size <= 4*1024*1024 for item in infos)
manifest_raw = archive.read('SOURCE_FILES.json')
assert hashlib.sha256(manifest_raw).hexdigest() == plan['source_manifest_sha256']
files = json.loads(manifest_raw)['files']
assert set(archive.namelist()) == set(files) | {'SOURCE_FILES.json'}
info = os.statvfs(prefix)
assert info.f_bavail*info.f_frsize >= plan['minimum_volume_free_bytes']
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
for relative in sorted(archive.namelist()):
    part = PurePosixPath(relative)
    assert not part.is_absolute() and all(x not in ('.', '..', '') for x in part.parts)
    data = archive.read(relative)
    if relative == 'SOURCE_FILES.json':
        assert data == manifest_raw
    else:
        expected = files[relative]
        assert len(data) == expected['bytes'] and hashlib.sha256(data).hexdigest() == expected['sha256']
    write_once(root/'source'/relative, data)
    copied += len(data)
write_once(root/'BUILD_PLAN_v2.json', plan_raw)
write_once(root/'qualify_build_v2.py', owner_raw)
usage = resource.getrusage(resource.RUSAGE_SELF)
receipt = {
    'schema': 'hepta.shared-bundle.source-copy-before-owner.v1',
    'source_files': len(infos), 'source_bytes': copied,
    'source_manifest_sha256': plan['source_manifest_sha256'],
    'native_named_manifest_sha256': plan['native_named_manifest_sha256'],
    'pre_owner_main_wall_seconds': time.monotonic()-started,
    'whole_process_cpu_at_owner_handoff': usage.ru_utime+usage.ru_stime,
    'scope': 'Same process source extraction. CPU and elapsed wall are already included in complete owner gates; do not add twice. No child, Cargo or science call.',
}
write_once(root/'SOURCE_COPY_RECEIPT.json', (json.dumps(receipt, sort_keys=True)+'\n').encode())
print(json.dumps(receipt, sort_keys=True), flush=True)
sys.argv = [str(root/'qualify_build_v2.py'), str(root), repr(started)]
runpy.run_path(str(root/'qualify_build_v2.py'), run_name='__main__')
