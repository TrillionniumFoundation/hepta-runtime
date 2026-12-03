"""One bounded offline implementation build; no actual checkpoint/graph request.

Synthetic unit tests do execute small native arithmetic/NN/DP/QR fixtures.
They are not described as zero computation or new model-quality evidence.
"""
from pathlib import Path
import ctypes
import hashlib
import json
import math
import os
import re
import resource
import signal
import subprocess
import sys
import time


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def cpu(kind):
    usage = resource.getrusage(kind)
    return usage.ru_utime + usage.ru_stime


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def children():
    result = set()
    for path in Path('/proc/self/task').glob('*/children'):
        result.update(int(value) for value in path.read_text().split())
    return sorted(result)


def reap_owned(timeout):
    """Used only after this fresh process established an initially empty child set."""
    deadline = time.monotonic() + timeout
    adopted = []
    while True:
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                pid = 0
            if not pid:
                break
            adopted.append({'pid': pid, 'wait_status': status})
        remaining = children()
        if not remaining or time.monotonic() >= deadline:
            return adopted, remaining
        for pid in remaining:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        time.sleep(0.01)


def main():
    wall_start = time.monotonic()
    root = Path(sys.argv[1]).resolve(strict=True)
    raw_plan = (root / 'BUILD_PLAN_v2.json').read_bytes()
    plan = json.loads(raw_plan)
    assert plan['schema'] == 'hepta.wsp.composed-offline-build-plan.v2'
    assert sha(Path(__file__).read_bytes()) == plan['runner_sha256']
    output = root / plan['output_directory']
    output.mkdir(exist_ok=False)
    result = dict(schema='hepta.wsp.composed-offline-build-result.v2', status='RUNNING',
                  plan_sha256=sha(raw_plan), commands=[], actual_checkpoint_calls=0,
                  actual_graph_qualification_calls=0, full_runtime_build_claimed=False,
                  synthetic_unit_arithmetic_is_nonzero=True, cost_partial=False,
                  cleanup_incomplete=False, automatic_retry=False)
    write(output / 'RESULT.json', result)
    isolated = False
    launched = False
    child_origin = cpu(resource.RUSAGE_CHILDREN)
    try:
        assert children() == [], 'initial child isolation failed; do not clean unrelated children'
        libc = ctypes.CDLL(None, use_errno=True)
        assert libc.prctl(36, 1, 0, 0, 0) == 0, 'cannot establish child subreaper'
        isolated = True
        source = root / 'source'
        manifest_raw = (source / 'SOURCE_FILES.json').read_bytes()
        assert sha(manifest_raw) == plan['source_manifest_sha256']
        manifest = json.loads(manifest_raw)
        for relative, pin in manifest['files'].items():
            raw = (source / relative).read_bytes()
            assert len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], relative
        result['source_manifest_sha256'] = sha(manifest_raw)
        result['native_named_manifest_sha256'] = plan['native_named_manifest_sha256']
        environment = os.environ.copy()
        environment.update(plan['environment'])
        for index, item in enumerate(plan['commands']):
            remaining_cpu = plan['aggregate_child_cpu_limit'] - (cpu(resource.RUSAGE_CHILDREN) - child_origin)
            remaining_wall = plan['aggregate_wall_limit'] - (time.monotonic() - wall_start)
            assert remaining_cpu > 0 and remaining_wall > 0, 'build budget exhausted'
            command = item['argv']
            stdout_path = output / f'{index:02d}.stdout'
            stderr_path = output / f'{index:02d}.stderr'
            before_cpu, before_wall = cpu(resource.RUSAGE_CHILDREN), time.monotonic()
            row = dict(index=index, argv=command, cwd=item['cwd'], child_reaped=False,
                       timed_out=False, cleanup_incomplete=False, cost_partial=False)
            result['commands'].append(row)

            def limits():
                resource.setrlimit(resource.RLIMIT_CPU, (max(1, math.ceil(remaining_cpu)), max(2, math.ceil(remaining_cpu)+1)))
                resource.setrlimit(resource.RLIMIT_AS, (plan['child_address_space_limit'],) * 2)
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                resource.setrlimit(resource.RLIMIT_FSIZE, (256*1024*1024,) * 2)

            with stdout_path.open('xb') as stdout, stderr_path.open('xb') as stderr:
                process = subprocess.Popen(command, cwd=source/item['cwd'], env=environment,
                                           stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                           start_new_session=True, preexec_fn=limits)
                launched = True
                try:
                    row['exit_code'] = process.wait(timeout=remaining_wall)
                    row['child_reaped'] = True
                except BaseException:
                    row['timed_out'] = True
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    try:
                        row['exit_code'] = process.wait(timeout=5)
                        row['child_reaped'] = True
                    except subprocess.TimeoutExpired:
                        row.update(cleanup_incomplete=True, cost_partial=True)
                    raise
                finally:
                    # Cargo normally waits for rustc descendants. Any remaining
                    # adopted child is a failed ownership gate, never a pass.
                    extra, alive = reap_owned(5)
                    row['adopted_children_reaped'] = extra
                    row['live_children_after_cleanup'] = alive
                    if extra or alive:
                        row.update(cleanup_incomplete=bool(alive), cost_partial=True)
                    row.update(child_cpu_seconds=cpu(resource.RUSAGE_CHILDREN)-before_cpu,
                               wall_seconds=time.monotonic()-before_wall)
                    for key, path in [('stdout', stdout_path), ('stderr', stderr_path)]:
                        raw = path.read_bytes()
                        row[key] = dict(path=path.name, bytes=len(raw), sha256=sha(raw))
                    write(output/'RESULT.json', result)
            assert row['exit_code'] == 0 and not row['timed_out'], 'failed gate; preserve output'
            assert not row['adopted_children_reaped'] and not row['live_children_after_cleanup'], 'compiler child ownership failure'
            expected = item.get('expected_tests')
            if expected is not None:
                summaries = re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;', stdout_path.read_text())
                assert summaries and sum(int(values[0]) for values in summaries) == expected, summaries
                assert all(values[1:] == ('0', '0', '0', '0') for values in summaries), summaries
                row['exact_test_count_verified'] = expected
            print(json.dumps(row), flush=True)
        result['binaries'] = []
        for binary_name, retained_name in plan['binaries']:
            raw = (Path(environment['CARGO_TARGET_DIR'])/'release'/binary_name).read_bytes()
            retained = root/retained_name
            with retained.open('xb') as file:
                file.write(raw)
            retained.chmod(0o500)
            result['binaries'].append(dict(path=str(retained), bytes=len(raw), sha256=sha(raw)))
        for relative, pin in manifest['files'].items():
            raw = (source/relative).read_bytes()
            assert len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], 'source changed during build'
        assert (source/'SOURCE_FILES.json').read_bytes() == manifest_raw, 'manifest changed during build'
        result['status'] = 'PASS_OFFLINE_BUILD_AND_MANUFACTURED_UNIT_GATES'
    except BaseException as error:
        result.update(status='FAILED_PRESERVED_NO_RETRY', error=f'{type(error).__name__}: {error}')
        raise
    finally:
        if isolated and launched:
            extra, alive = reap_owned(5)
            result['final_adopted_children'] = extra
            result['live_children_after_final_cleanup'] = alive
            if extra or alive:
                result.update(status='FAILED_CHILD_OWNERSHIP', cost_partial=True, cleanup_incomplete=bool(alive))
        rows = result['commands']
        result['cost_partial'] |= any(row['cost_partial'] or not row['child_reaped'] for row in rows)
        result['cleanup_incomplete'] |= any(row['cleanup_incomplete'] for row in rows)
        result['aggregate_child_cpu_seconds'] = cpu(resource.RUSAGE_CHILDREN)-child_origin
        result['full_owner_cpu_seconds'] = cpu(resource.RUSAGE_SELF)
        result['combined_cpu_seconds'] = result['aggregate_child_cpu_seconds']+result['full_owner_cpu_seconds']
        result['aggregate_wall_seconds'] = time.monotonic()-wall_start
        within = (result['aggregate_child_cpu_seconds'] <= plan['aggregate_child_cpu_limit']
                  and result['combined_cpu_seconds'] <= plan['combined_cpu_limit']
                  and result['aggregate_wall_seconds'] <= plan['aggregate_wall_limit']
                  and not result['cost_partial'] and not result['cleanup_incomplete'])
        result['final_aggregate_budget_gate_passed'] = within
        if result['status'].startswith('PASS_') and not within:
            result['status'] = 'FAILED_FINAL_AGGREGATE_BUDGET'
        result['measurement_scope'] = 'Full waited children and owner process CPU including imports; wall begins at main entry. Source verification, commands, logs and binary copy included. Final receipt serialization/output excluded. Per-process CPU rlimit is not a process-tree CPU meter; complete aggregate acceptance is separate.'
        write(output/'RESULT.json', result)
        print(json.dumps({key:value for key,value in result.items() if key!='commands'}), flush=True)
        if not result['status'].startswith('PASS_'):
            sys.exit(1)


if __name__ == '__main__':
    main()
