"""Use the actual E launcher and unchanged R6 runner as independent oracles."""
from __future__ import annotations

import ctypes
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import traceback
import types


OWN = Path('/home/qian-qi/HeptaRuntimeTasks/hia-operator-initial-cwd-20261203-2c4ada-v1')
PRODUCT = Path('/home/qian-qi/HeptaRuntimeTasks/hia-common-D6-R6-installed-20261203-2c4ada')
SOURCE = PRODUCT / 'hepta'
RUNTIME = PRODUCT / 'runtime'
ACCEPTANCE = PRODUCT / 'campaign-E-v1/acceptance'
CONTROLLER = ACCEPTANCE / 'private/native-installation/controller/53ee019dc9ea2c78cde2ca5371e67384729cbd35a4dacfeecbbef708f70ab3d3'
OUT = OWN / 'native-cwd-execution-v1'
PINS = {
    'hia-job-launch': 'b17454f57893e5dcfada68309251dc95c9c69b1e3d58195231a0652d1aafd86b',
    'hia-worker-prepare': '9f225ac172ca158621efc5bd26ef4e9358bc2920a53925f52cdc447c68404e3d',
    'hia-job-receipt': '8e1a74c42f54ebe24dbddc4476e33eb4a11b7e178899142ff1c86754ea4c24d2',
    'hia-job-supervisor': '2a5a14a31ada0092ea57030c7605b11541d43ac9facbf88fcb295edc44ae1126',
}
CASES = ['operator-initial-cwd-allowed', 'operator-initial-cwd-required',
         'operator-initial-cwd-outside', 'operator-initial-cwd-component-boundary',
         'operator-initial-cwd-symlink-escape']


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def file_identity(path):
    before = path.stat(follow_symlinks=False)
    raw = path.read_bytes()
    after = path.stat(follow_symlinks=False)
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    assert tuple(getattr(before, key) for key in fields) == tuple(getattr(after, key) for key in fields)
    return {'bytes': len(raw), 'sha256': digest(raw),
            'metadata': {key: getattr(before, key) for key in fields}}


os.umask(0o077)
OUT.mkdir(mode=0o700)
report = {'schema': 'hia-operator-initial-cwd-execution.v1', 'status': 'HOLD',
          'original_parent_status': 'HOLD', 'whole_installation_qualified': False,
          'original_configuration_changed': False, 'model_requests': 0,
          'filesystem_sandbox_claimed': False}
start = time.monotonic_ns()
inputs = [CONTROLLER / name for name in PINS]
inputs += [ACCEPTANCE / 'report.json', ACCEPTANCE / 'private/native-installation/runtime-config.json',
           RUNTIME / 'src/mcp/runtime/jobs.rs', OWN / 'hepta/tools/qualify_hia_job_launch.py',
           OWN / 'native-config-component-v1/changed-config.flat']
before = {str(path): file_identity(path) for path in inputs}
try:
    for name, expected_sha in PINS.items():
        assert before[str(CONTROLLER / name)]['sha256'] == expected_sha
    runtime_source = RUNTIME / 'src/mcp/runtime/jobs.rs'
    assert runtime_source.read_bytes() == subprocess.check_output([
        'git', '--no-replace-objects', '-C', str(RUNTIME), 'show',
        '79cd6acdc6a412152a8fc80cc12097d1122a57f0:src/mcp/runtime/jobs.rs'])
    assert before[str(OWN / 'hepta/tools/qualify_hia_job_launch.py')]['sha256'] == 'a9fc44760b814c77cf786f7092e91ca245ecd82f1462a46332aac8ccf0508951'
    package = types.ModuleType('tools')
    package.__path__ = [str(OWN / 'hepta/tools'), str(SOURCE / 'tools')]
    sys.modules['tools'] = package
    sys.path[:0] = [str(OWN / 'hepta'), str(SOURCE)]
    from tools.qualify_hia_mcp_service_config import expected
    flat = (OWN / 'native-config-component-v1/changed-config.flat').read_bytes()
    assert digest(flat) == '6d1a8efb6fedd6c2edab01bed738b676dde49db46b80d33513690e92bea13775'
    original_input = Path('/home/qian-qi/HeptaRuntimeTasks/hia-E-service-native-config-diagnosis-20261203-2c4ada-v1/actual-original-E.input.json').read_bytes()
    assert digest(original_input) == 'f869f37cc9950f686d225670b62af59a7706b978f4ccf1fa4b1df3d40c803421'
    fd = os.memfd_create('hia-cwd-actual-config-policy', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        remaining = memoryview(flat)
        while remaining:
            remaining = remaining[os.write(fd, remaining):]
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, 15)
        assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) == 15
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
        libc.mmap.restype = ctypes.c_void_p
        address = libc.mmap(None, len(flat), mmap.PROT_READ | mmap.PROT_EXEC, mmap.MAP_PRIVATE, fd, 0)
        assert address not in (None, ctypes.c_void_p(-1).value)
        try:
            with open('/proc/self/mem', 'rb', buffering=0) as memory:
                memory.seek(address)
                assert memory.read(len(flat)) == flat
            entry = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p, ctypes.c_size_t,
                                     ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t)(address)
            ib = ctypes.create_string_buffer(original_input)
            ob = ctypes.create_string_buffer(4 << 20)
            wb = ctypes.create_string_buffer(64 + 262144 * 72 + (9 << 20))
            began = time.monotonic_ns()
            rc = int(entry(ib, len(original_input), ob, len(ob), wb, len(wb)))
            elapsed = time.monotonic_ns() - began
            assert 0 < rc <= len(ob), rc
            body = ob.raw[:rc]
            parsed = json.loads(body)
            wanted = expected(json.loads(original_input))
            assert parsed == wanted
            assert parsed['host']['allowed_cwd_prefixes']
            (OUT / 'actual-E-config-output.json').write_bytes(body)
            with open('/proc/self/mem', 'rb', buffering=0) as memory:
                memory.seek(address)
                assert memory.read(len(flat)) == flat
            report['actual_original_E_configuration'] = {
                'input_sha256': digest(original_input), 'native_return': rc,
                'output_sha256': digest(body), 'elapsed_ns': elapsed,
                'all_expected_fields_equal': True, 'nonempty_cwd_allowlist_retained': True,
                'sealed_fd_rx_memory_before_after_equal': True}
        finally:
            libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            assert libc.munmap(address, len(flat)) == 0
    finally:
        os.close(fd)
    argv = [sys.executable, '-I', '-B', str(OWN / 'hepta/tools/qualify_hia_job_launch.py'),
            '--executable', str(CONTROLLER / 'hia-job-launch'), '--runtime-source', str(runtime_source),
            '--encoder', str(CONTROLLER / 'hia-worker-prepare'),
            '--writer', str(CONTROLLER / 'hia-job-receipt'),
            '--supervisor', str(CONTROLLER / 'hia-job-supervisor'),
            '--output', str(OUT / 'launch-qualification')]
    for case in CASES:
        argv += ['--case', case]
    began = time.monotonic_ns()
    with (OUT / 'stdout').open('xb') as stdout, (OUT / 'stderr').open('xb') as stderr:
        child = subprocess.Popen(argv, cwd=OUT, stdout=stdout, stderr=stderr,
                                 stdin=subprocess.DEVNULL, start_new_session=True)
        timed_out = False
        try:
            child.wait(timeout=180)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=3)
    report['qualification_process'] = {'argv': argv, 'exit_code': child.returncode,
        'timed_out': timed_out, 'elapsed_ns': time.monotonic_ns() - began,
        'outer_work_budget_seconds': 180, 'cleanup_budget_seconds': 3,
        'original_pair_child_timeout_seconds': 30, 'original_workload_timeout_seconds': 3,
        'stdout': file_identity(OUT / 'stdout'), 'stderr': file_identity(OUT / 'stderr')}
    assert not timed_out and child.returncode == 0
    result = json.loads((OUT / 'launch-qualification/result.json').read_bytes())
    assert result['success'] and result['exec_trace_qualified'] and result['behavior_pairs_passed']
    assert result['scope'] == 'NAMED_COMPONENT_CASES' and result['cases'] == 5
    assert result['requested_cases'] == CASES
    assert len(result['rows']) == 10
    report['launcher_qualification'] = result
    report['status'] = 'INITIAL_CWD_COMPONENT_PASS_PARENT_HOLD'
except BaseException as exc:
    report['failure'] = {'type': type(exc).__name__, 'message': str(exc), 'traceback': traceback.format_exc()}
finally:
    report['inputs_before'] = before
    report['inputs_after'] = {str(path): file_identity(path) for path in inputs}
    report['original_inputs_unchanged'] = report['inputs_before'] == report['inputs_after']
    if not report['original_inputs_unchanged']:
        report['status'] = 'HOLD'
    report['elapsed_ns'] = time.monotonic_ns() - start
    (OUT / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: value for key, value in report.items() if key not in ('inputs_before', 'inputs_after', 'launcher_qualification')}, sort_keys=True))
    if report['status'] != 'INITIAL_CWD_COMPONENT_PASS_PARENT_HOLD':
        raise SystemExit(1)
