"""One frozen finite qualification of the already-proved CMOV artifact.

The existing immutable HIA runner owns its subprocess, sealed image and loader
identity. This is an isolated qualification, not a live profile admission.
"""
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
COMPILER = ROOT.parents[1] / 'runtime/compiler_62649'
sys.path.insert(0, str(COMPILER))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def put(path, obj):
    raw = (json.dumps(obj, sort_keys=True, indent=2) + '\n').encode()
    with path.open('xb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def timeout(signum, frame):
    raise TimeoutError('bounded finite qualification signal ' + str(signum))


def main():
    resource.setrlimit(resource.RLIMIT_CPU, (45, 50))
    resource.setrlimit(resource.RLIMIT_AS, (1024 ** 3, 1024 ** 3))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGALRM, timeout)
    signal.signal(signal.SIGXCPU, timeout)
    signal.alarm(55)
    started_cpu, started_wall = time.process_time_ns(), time.monotonic_ns()
    freeze = json.loads((ROOT / 'SOURCE_FREEZE.json').read_text())
    for source, pin in freeze['files'].items():
        data = Path(source).read_bytes()
        assert len(data) == pin['bytes'] and digest(data) == pin['sha256'], source
    proof = json.loads((ROOT / 'PROOF_RESULT.json').read_text())
    assert proof['round_completed'] and proof['positive_refinement_proved']
    assert [x['result'] for x in proof['cases']] == ['unsat', 'sat', 'sat']
    workload = json.loads((ROOT / 'WORKLOAD.json').read_text())
    assert len(workload['cases']) == 237
    assert workload['warmup_iterations'] == 0 and workload['repetitions'] == 1
    image = (ROOT / 'program.so').read_bytes()
    assert digest(image) == '22f414f992c1666643675d2808fdf3e3f55b8ed90ca4ef1b622d38d0dd0ca062'
    out = ROOT / 'run'
    out.mkdir(mode=0o700)
    scratch = out / 'scratch'
    scratch.mkdir(mode=0o700)
    put(out / 'INTENT.json', {
        'schema': 'hepta-wsp-cmov-finite-intent-v1',
        'source_freeze_sha256': digest((ROOT / 'SOURCE_FREEZE.json').read_bytes()),
        'artifact_sha256': digest(image),
        'workload_sha256': digest((ROOT / 'WORKLOAD.json').read_bytes()),
        'proof_sha256': digest((ROOT / 'PROOF_RESULT.json').read_bytes()),
        'planned_native_batches': 1, 'planned_native_calls': 237,
        'prior_to_dispatch': True, 'unobserved_failure_call_bound': [0, 237],
        'automatic_retry': False,
    })
    from hepta.hia_agent_runner import run_native_batch
    child_start = resource.getrusage(resource.RUSAGE_CHILDREN)
    record = run_native_batch(
        image, {'gate': {'params': ['u64', 'u64', 'u64'], 'returns': ['u64']}},
        workload['cases'], warmup=0, repetitions=1, timeout_ms=15000,
        memory_bytes=256 * 1024 * 1024, _temporary_root=str(scratch),
    )
    child_end = resource.getrusage(resource.RUSAGE_CHILDREN)
    put(out / 'NATIVE_REPORT.json', record)
    assert record['status'] == 'returned' and record['termination_confirmed']
    assert record['started'] and record['returncode'] == 0
    report = record['report']
    assert report['complete'] and report['measured_calls'] == 237
    assert report['artifact_sha256'] == digest(image)
    assert report['completed_cases'] == report['planned_cases'] == 237
    counts = {}
    assert len(report['observations']) == len(workload['cases'])
    for case, observation in zip(workload['cases'], report['observations']):
        assert observation['status'] == 'returned'
        assert observation['values'] == case['expected']['values']
        assert observation['mismatch'] is False
        answer = str(observation['values'][0])
        counts[answer] = counts.get(answer, 0) + 1
    put(out / 'RESULT.json', {
        'schema': 'hepta-wsp-cmov-finite-result-v1',
        'all_expected_match': True, 'planned_cases': 237, 'native_calls': 237,
        'native_batches': 1, 'action_counts': counts,
        'artifact_sha256': digest(image),
        'native_report_sha256': digest((out / 'NATIVE_REPORT.json').read_bytes()),
        'native_child_wall_ns': record['wall_ns'],
        'native_plus_ctypes_ns': report['total_native_ns'],
        'child_lifecycle_CPU_seconds': child_end.ru_utime + child_end.ru_stime - child_start.ru_utime - child_start.ru_stime,
        'parent_CPU_ns': time.process_time_ns() - started_cpu,
        'parent_wall_ns': time.monotonic_ns() - started_wall,
        'new_compilations': 0, 'new_solver_queries': 0, 'new_VM_calls': 0,
        'new_model_calls': 0, 'new_gradient_updates': 0,
        'production_adoption': False, 'live_profile_admission': False,
        'scope': 'Exact retained CMOV image, existing sealed-image HIA runner, frozen 237 cases after independent compositional proof review.',
        'speedup_or_quality_claimed': False,
    })
    signal.alarm(0)
    print(json.dumps({'completed': True, 'native_calls': 237, 'counts': counts}))


if __name__ == '__main__':
    main()
