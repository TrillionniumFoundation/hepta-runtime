# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Frozen source checks and bounded stage custody; not a replacement Runtime."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT.parent
sys.path.insert(0, str(RUNTIME / 'factored_batch_recovery_v1'))
from durable import DurableWriter
sys.path.insert(0, str(RUNTIME / 'terminal_closed_native_v1'))
from common import snapshot


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def read(path):
    return json.loads(Path(path).read_bytes())


def check_sources():
    if sys.flags.optimize != 0:
        raise ValueError('optimized Python is outside the owner qualification profile')
    freeze = read(ROOT / 'OWNER_SOURCE_FREEZE.json')
    for name, expected in freeze['files'].items():
        if pin((ROOT / name).read_bytes()) != expected:
            raise ValueError('frozen trajectory source/input changed: ' + name)
    for name, expected in freeze['dependencies'].items():
        if pin((RUNTIME / name).read_bytes()) != expected:
            raise ValueError('reused dependency changed: ' + name)
    compiler = RUNTIME / 'compiler_62649'
    for name, expected in freeze['compiler_files'].items():
        if pin((compiler / name).read_bytes()) != expected:
            raise ValueError('original compiler changed: ' + name)
    if any(compiler.rglob('*.pyc')) or any(ROOT.rglob('*.pyc')):
        raise ValueError('unbound bytecode is forbidden')
    if any(name.startswith('HEPTA_HIA_') for name in os.environ):
        raise ValueError('selected live HIA environment is not this isolated profile')
    if pin(Path(sys.executable).resolve().read_bytes()) != freeze['python_executable']:
        raise ValueError('Python executable identity changed')
    if pin(Path(freeze['linker']).read_bytes()) != freeze['linker_executable']:
        raise ValueError('linker identity changed')
    return freeze


def interrupt(signum, _frame):
    raise TimeoutError('frozen trajectory stage deadline')


def enter_stage(label, parent_pid):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent_pid:
        raise RuntimeError('stage parent-death identity failed')
    check_sources()
    protocol = read(ROOT / 'OWNER_PROTOCOL.json')
    bounds = protocol['stages'][label]
    if not (0 < protocol['native_child_wall_ms'] <= protocol['context_total_wall_ms']
            <= 1000 * bounds['CPU_soft_hard_seconds'][1]):
        raise ValueError('reference/native child CPU request could exceed inherited hard limit')
    resource.setrlimit(resource.RLIMIT_CPU, tuple(bounds['CPU_soft_hard_seconds']))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3,) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024 ** 2,) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    affinity = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {affinity[0]})
    signal.signal(signal.SIGALRM, interrupt)
    signal.signal(signal.SIGXCPU, interrupt)
    signal.alarm(bounds['stage_wall_seconds'])
    directory = Path(protocol['output_root']) / label
    directory.mkdir(mode=0o700)
    scratch = directory / 'tmp'
    scratch.mkdir(mode=0o700)
    os.environ['TMPDIR'] = str(scratch)
    writer = DurableWriter(directory)
    return protocol, directory, writer


class Record:
    def __init__(self, label, directory, writer):
        self.label, self.directory, self.writer = label, directory, writer
        self.start, self.wall = time.process_time(), time.monotonic()
        r = resource.getrusage(resource.RUSAGE_CHILDREN)
        self.child_cpu = r.ru_utime + r.ru_stime
        self.sequence = 0
        self.data = {'schema': 'hepta-trajectory-stage-v1', 'stage': label,
            'completed': False, 'phase': 'created', 'active_bounds': {},
            'native_calls_confirmed': 0, 'new_model_DP_gradient_world_calls': [0] * 4,
            'production_adoption': False, 'live_MCP_called': False,
            'scope': 'isolated Linux embedding; not current MCP controller or a full Rust Runtime release gate',
            'native_kernel_CPU_seconds': None, 'automatic_retries': 0}
        writer.save(directory / 'START.json', dict(self.data))
        self.save()

    def save(self):
        r = resource.getrusage(resource.RUSAGE_CHILDREN)
        self.data.update(self_CPU_seconds=time.process_time() - self.start,
            waited_children_CPU_seconds=r.ru_utime + r.ru_stime - self.child_cpu,
            wall_seconds=time.monotonic() - self.wall)
        snapshot(self.directory / 'SUMMARY.json', self.data)

    def phase(self, name, bounds):
        self.data.update(phase=name, active_bounds=bounds)
        self.writer.save(self.directory / ('PHASE_%03d.json' % self.sequence), dict(self.data))
        self.sequence += 1
        self.save()

    def finish(self):
        signal.alarm(0)
        self.save()
        self.writer.release_reserve()
        try:
            self.writer.save(self.directory / 'RESULT.json', dict(self.data))
        except BaseException as error:
            self.data.update(completed=False, result_persistence_failure=type(error).__name__)
        finally:
            snapshot(self.directory / 'SUMMARY.json', self.data)
