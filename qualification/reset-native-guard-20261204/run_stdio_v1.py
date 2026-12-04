"""Bounded isolated MCP qualification of the actual compiled Runtime."""

from pathlib import Path
import gzip
import hashlib
import json
import os
import platform
import shutil
import subprocess
import tarfile
import time

ROOT = Path('/home/qian-qi/work/wsp-reset-native-guard-20261204-v1')
SOURCE = ROOT / 'source'
BUILD_SHA = '52ae2dd0f298eac5b02d31f39ba47127d29e30f51dc45d2e40487a3dba9433a9'
BINARY_SHA = 'fd253224e65b833c6b3b198c0bfa4aae5932f6d88e5e0f62f95a7a68de1c095c'
MANIFEST_SHA = '6f99ee0b353ecbe43b1a429c91581b600674cc5bcec5c57a354ac13f976f769b'
ARCHIVE = Path('/home/qian-qi/work/wsp-reset-native-stdio-harness-20261204-v1.tar.gz')
ARCHIVE_SHA = 'c1b2748150fca254b4eed523e7ac94ec105cd836d2039efeb9306f833b62343e'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def manifest():
    return {str(p.relative_to(SOURCE)): {'bytes': p.stat().st_size, 'sha256': digest(p)}
            for p in sorted(SOURCE.rglob('*')) if p.is_file()}


started = time.perf_counter()
assert digest(ROOT / 'BUILD_V4.json') == BUILD_SHA
build = json.loads((ROOT / 'BUILD_V4.json').read_text())
assert build['status'] == 'PASS' and build['binary_sha256'] == BINARY_SHA
assert digest(ROOT / 'SOURCE_MANIFEST_V4.json') == MANIFEST_SHA
before = json.loads((ROOT / 'SOURCE_MANIFEST_V4.json').read_text())
assert manifest() == before
assert digest(ARCHIVE) == ARCHIVE_SHA
harness = ROOT / 'stdio-harness-v1'
harness.mkdir(mode=0o700, exist_ok=False)
names = {'stdio_qualification.py', 'mcp_transport.py', 'owned_cleanup.py'}
with tarfile.open(ARCHIVE, 'r:gz') as bundle:
    assert set(bundle.getnames()) == names and all(m.isfile() for m in bundle.getmembers())
    bundle.extractall(harness, filter='data')
harness_inputs = {p.name: {'bytes': p.stat().st_size, 'sha256': digest(p)}
                  for p in sorted(harness.iterdir())}
qualified = ROOT / 'qualified-cli-v1'
qualified.mkdir(mode=0o700, exist_ok=False)
binary = qualified / 'hepta-runtime'
original_binary = Path(build['binary_path'])
assert digest(original_binary) == BINARY_SHA
# Cargo may link its target/debug name to a deps executable. Own a separate copy
# so descriptor admission does not have to relax its single-link requirement.
shutil.copyfile(original_binary, binary)
binary.chmod(0o700)
assert binary.stat().st_nlink == 1 and digest(binary) == BINARY_SHA
output = ROOT / 'stdio-v1'
argv = ['/usr/bin/python3', str(harness / 'stdio_qualification.py'),
        '--source', str(SOURCE), '--binary', str(binary),
        '--expected-binary-sha256', BINARY_SHA, '--output', str(output)]
env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', TMPDIR=str(ROOT / 'tmp'))
os.umask(0o077)
receipt = {'schema': 'hepta.reset-native-mcp-execution.v1', 'status': 'running',
           'argv': argv, 'binary_sha256': BINARY_SHA, 'build_receipt_sha256': BUILD_SHA,
           'source_manifest_sha256': MANIFEST_SHA, 'harness_archive_sha256': ARCHIVE_SHA,
           'harness_files': harness_inputs, 'hostname': platform.node(),
           'platform': platform.platform(), 'memory_cap_bytes': 2147483648,
           'cpu_quota_percent': 100, 'nice': 19, 'live_services_modified': False}
try:
    with (ROOT / 'stdio-v1.stdout').open('wb') as out, (ROOT / 'stdio-v1.stderr').open('wb') as err:
        process = subprocess.run(argv, cwd=harness, env=env, stdout=out, stderr=err, timeout=210)
    receipt['exit_code'] = process.returncode
    receipt['source_unchanged'] = manifest() == before
    receipt['binary_copies_unchanged'] = digest(binary) == digest(original_binary) == BINARY_SHA
    result = json.loads((output / 'RESULT.json').read_text())
    receipt['result_sha256'] = digest(output / 'RESULT.json')
    receipt['result_status'] = result['status']
    transcript = output / 'rpc-transcript.json'
    packed = output / 'rpc-transcript.json.gz'
    packed.write_bytes(gzip.compress(transcript.read_bytes(), mtime=0))
    receipt['transcript_sha256'] = digest(transcript)
    receipt['transcript_gzip_sha256'] = digest(packed)
    assert process.returncode == 0 and result['status'] == 'PASS'
    assert receipt['source_unchanged'] and receipt['binary_copies_unchanged']
    receipt['status'] = 'PASS'
except BaseException as error:
    receipt.update(status='FAIL', error=f'{type(error).__name__}: {error}')
    raise
finally:
    receipt['elapsed_seconds'] = time.perf_counter() - started
    receipt['streams'] = {n: {'bytes': (ROOT / n).stat().st_size, 'sha256': digest(ROOT / n)}
                          for n in ['stdio-v1.stdout', 'stdio-v1.stderr'] if (ROOT / n).is_file()}
    (ROOT / 'STDIO_EXECUTION_V1.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps(receipt))
