"""Owned component qualification; never mutates the frozen E installation."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time
import traceback
import types


OWN = Path('/home/qian-qi/HeptaRuntimeTasks/hia-operator-initial-cwd-20261203-2c4ada-v1')
PRODUCT = Path('/home/qian-qi/HeptaRuntimeTasks/hia-common-D6-R6-installed-20261203-2c4ada')
SOURCE = PRODUCT / 'hepta'
HEAD = 'c981ee2e9a51406803735c230177321c5cdf59b4'
ACCEPTANCE = PRODUCT / 'campaign-E-v1/acceptance'
DEPOT = ACCEPTANCE / 'default-distribution/omitted/ordinary-depot/bb15a06f34401464522278c360ec0bc15008e6b271d1a7671fbffb1ca9ed56ab'
BUILDER = DEPOT / 'hia-source-build'
BUILDER_SHA = 'd3f6ad17b19c179fa799e80d0220e2c20cfe17af2a007b40dd04c16219818073'
B3 = ACCEPTANCE / 'default-distribution/omitted/work-0/cold.native-cold/cold/qualification/base/B3.flat'
DIAG = Path('/home/qian-qi/HeptaRuntimeTasks/hia-E-service-native-config-diagnosis-20261203-2c4ada-v1')
GENERATED = OWN / 'hepta/examples/hia_bootstrap/mcp_service_config.hepta'
GENERATED_SHA = '8c2844764607d6c2bc90e0e83dc228822f84c91030b896b14f4b2169901c9eca'
OUT = OWN / 'native-config-component-v1'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    info = path.stat(follow_symlinks=False)
    assert stat.S_ISREG(info.st_mode)
    raw = path.read_bytes()
    after = path.stat(follow_symlinks=False)
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    assert tuple(getattr(info, key) for key in fields) == tuple(getattr(after, key) for key in fields)
    return {'path': str(path), 'bytes': len(raw), 'sha256': digest(raw),
            'device': info.st_dev, 'inode': info.st_ino, 'mode': stat.S_IMODE(info.st_mode),
            'nlink': info.st_nlink, 'mtime_ns': info.st_mtime_ns, 'ctime_ns': info.st_ctime_ns}


def git(*args):
    return subprocess.check_output(['git', '--no-replace-objects', '-C', str(SOURCE), *args])


def owned(label, argv, *, data=None, pass_fds=(), environment=None, limit=120):
    area = OUT / label
    area.mkdir(mode=0o700)
    start = time.monotonic_ns()
    row = {'label': label, 'argv': argv, 'work_budget_seconds': limit,
           'cleanup_budget_seconds': 3, 'elapsed_ns': None, 'exit_code': None,
           'timed_out': False, 'cleanup_reaped': False}
    if data is not None:
        (area / 'stdin.bin').write_bytes(data)
        row['stdin_bytes'] = len(data)
        row['stdin_sha256'] = digest(data)
    with (area / 'stdout').open('xb') as stdout, (area / 'stderr').open('xb') as stderr:
        child = subprocess.Popen(argv, cwd=area, env=environment,
                                 stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                                 stdout=stdout, stderr=stderr, pass_fds=pass_fds,
                                 start_new_session=True)
        try:
            child.communicate(data, timeout=limit)
            row['cleanup_reaped'] = True
        except subprocess.TimeoutExpired:
            row['timed_out'] = True
            os.killpg(child.pid, signal.SIGKILL)
            try:
                child.communicate(timeout=3)
                row['cleanup_reaped'] = True
            except subprocess.TimeoutExpired:
                row['cleanup_reaped'] = False
        row['exit_code'] = child.returncode
    row['elapsed_ns'] = time.monotonic_ns() - start
    for stream in ('stdout', 'stderr'):
        raw = (area / stream).read_bytes()
        row[stream] = {'bytes': len(raw), 'sha256': digest(raw)}
    (area / 'process.json').write_text(json.dumps(row, sort_keys=True, indent=2) + '\n')
    report['processes'].append(row)
    assert not row['timed_out'] and row['cleanup_reaped'] and row['exit_code'] == 0, row
    return (area / 'stdout').read_bytes()


os.umask(0o077)
OUT.mkdir(mode=0o700)
report = {'schema': 'hia-operator-initial-cwd-native-component.v1',
          'status': 'HOLD', 'whole_installation_qualified': False,
          'original_parent_status': 'HOLD', 'original_configuration_changed': False,
          'model_requests': 0, 'processes': [], 'source_head': HEAD}
start = time.monotonic_ns()
before = {}
fd = None
try:
    assert git('rev-parse', 'HEAD').decode().strip() == HEAD
    assert git('status', '--porcelain=v1', '--untracked-files=no') == b''
    for path in (BUILDER, B3, GENERATED, ACCEPTANCE / 'report.json',
                 ACCEPTANCE / 'private/native-installation/runtime-config.json',
                 DIAG / 'original-service-config.flat', DIAG / 'actual-original-E.input.json'):
        before[str(path)] = identity(path)
    assert before[str(BUILDER)]['sha256'] == BUILDER_SHA
    assert before[str(BUILDER)]['nlink'] == 1
    assert before[str(GENERATED)]['sha256'] == GENERATED_SHA
    package = types.ModuleType('tools')
    package.__path__ = [str(SOURCE / 'tools')]
    sys.modules['tools'] = package
    sys.path.insert(0, str(SOURCE))
    from tools.build_hia_source_build import _compiled_sources, _source_bundle
    native_source = SOURCE / 'examples/hia_bootstrap'
    original = (native_source / 'mcp_service_config.hepta').read_bytes()
    selfhost = (native_source / 'selfhost.hepta').read_bytes()
    packer = (native_source / 'source_build_packer.hepta').read_bytes()
    for rel, raw in (('mcp_service_config.hepta', original), ('selfhost.hepta', selfhost),
                     ('source_build_packer.hepta', packer)):
        assert raw == git('show', HEAD + ':examples/hia_bootstrap/' + rel)
    image = BUILDER.read_bytes()
    b3 = B3.read_bytes()
    assert image.count(b3) == 1
    fd = os.memfd_create('hia-cwd-component-source-builder', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    remaining = memoryview(image)
    while remaining:
        remaining = remaining[os.write(fd, remaining):]
    os.fchmod(fd, 0o500)
    seals = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
    assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) == 15
    compiled_rows = []
    for label, config in (('original', original), ('changed', GENERATED.read_bytes())):
        sources = {'source_build_policy.hepta': config, 'selfhost.hepta': selfhost,
                   'source_build_packer.hepta': packer}
        wire = _source_bundle(list(sources.values()))
        kit = owned(label + '-native-build', ['/proc/self/fd/' + str(fd), 'build'],
                    data=wire, pass_fds=(fd,), environment={'PATH': '', 'LANG': 'C.UTF-8'})
        assert report['processes'][-1]['stderr']['bytes'] == 0
        compiled = _compiled_sources(kit, sources)
        assert compiled['selfhost.hepta'] == b3
        flat = compiled['source_build_policy.hepta']
        (OUT / (label + '-config.flat')).write_bytes(flat)
        compiled_rows.append({'name': label, 'source_bytes': len(config), 'source_sha256': digest(config),
                              'flat_bytes': len(flat), 'flat_sha256': digest(flat),
                              'returned_selfhost_equals_actual_B3': True,
                              'exact_source_inventory_returned': True})
        if label == 'original':
            assert flat == (DIAG / 'original-service-config.flat').read_bytes()
    report['compiled'] = compiled_rows
    report['original_compilation_equals_installed_service_policy'] = True
    own_source = OWN / 'hepta'
    for rel in ('tests/test_hia_subprocess.py', 'tools/hia_job_launch_executable_fixture.c'):
        raw = (SOURCE / rel).read_bytes()
        assert raw == git('show', HEAD + ':' + rel)
        target = own_source / rel
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with target.open('xb') as output:
            output.write(raw)
    bootstrap = ('import runpy,sys,types; p=types.ModuleType("tools"); '
                 'p.__path__=' + repr([str(own_source / 'tools'), str(SOURCE / 'tools')]) + '; '
                 'sys.modules["tools"]=p; sys.path[:0]=' + repr([str(own_source), str(SOURCE)]) + '; '
                 'runpy.run_module("tools.qualify_hia_mcp_service_config",run_name="__main__",alter_sys=True)')
    owned('config-controls', [sys.executable, '-I', '-B', '-c', bootstrap,
                             '--flat', str(OUT / 'changed-config.flat'),
                             '--output', str(OUT / 'config-qualification')], environment=dict(os.environ))
    qualification = json.loads((OUT / 'config-qualification/qualification.json').read_bytes())
    assert qualification['passed'] is True and qualification['whole_mcp_server_qualified'] is False
    report['configuration_qualification'] = qualification
    exports = OWN / 'generated-source-export'
    exports.mkdir(mode=0o700)
    raw = GENERATED.read_bytes()
    assert raw.isascii()
    shards = []
    for index, begin in enumerate(range(0, len(raw), 24576)):
        chunk = raw[begin:begin + 24576]
        name = 'part-%03d.txt' % index
        (exports / name).write_bytes(chunk)
        shards.append({'name': name, 'offset': begin, 'bytes': len(chunk), 'sha256': digest(chunk)})
    manifest = {'source_bytes': len(raw), 'source_sha256': digest(raw), 'shards': shards}
    (exports / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True, indent=2) + '\n')
    report['generated_source_export'] = manifest
    report['status'] = 'CONFIGURATION_COMPONENT_PASS_PARENT_HOLD'
except BaseException as exc:
    report['failure'] = {'type': type(exc).__name__, 'message': str(exc), 'traceback': traceback.format_exc()}
finally:
    if fd is not None:
        os.close(fd)
    report['inputs_before'] = before
    report['inputs_after'] = {path: identity(Path(path)) for path in before}
    report['original_inputs_unchanged'] = report['inputs_before'] == report['inputs_after']
    report['original_source_still_clean'] = git('status', '--porcelain=v1', '--untracked-files=no') == b''
    if not report['original_inputs_unchanged'] or not report['original_source_still_clean']:
        report['status'] = 'HOLD'
    report['elapsed_ns'] = time.monotonic_ns() - start
    (OUT / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({k: v for k, v in report.items() if k != 'configuration_qualification'}, sort_keys=True))
    if report['status'] != 'CONFIGURATION_COMPONENT_PASS_PARENT_HOLD':
        raise SystemExit(1)
