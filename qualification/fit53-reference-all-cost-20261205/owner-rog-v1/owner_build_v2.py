"""One source-bound, resource-monitored full CLI qualification; no model study."""
from pathlib import Path
import hashlib
import json
import os
import re
import resource
import shutil
import signal
import subprocess
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def file_hash(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for b in iter(lambda: stream.read(65536), b''):
            h.update(b)
    return h.hexdigest()


def memory():
    fields = {r.split(':')[0]: int(r.split()[1]) * 1024 for r in Path('/proc/meminfo').read_text().splitlines()
              if r.startswith(('MemAvailable:', 'MemTotal:', 'SwapFree:'))}
    text = Path('/proc/pressure/memory').read_text()
    fields['memory_psi_raw'] = text
    fields['memory_full_avg10'] = next(float(v.split('=')[1]) for row in text.splitlines() if row.startswith('full ')
                                      for v in row.split() if v.startswith('avg10='))
    fields['monotonic_seconds'] = time.monotonic()
    try:
        group = next(r.split(':', 2)[2] for r in Path('/proc/self/cgroup').read_text().splitlines() if r.startswith('0::'))
        directory = Path('/sys/fs/cgroup') / group.lstrip('/')
        fields['own_cgroup'] = {name: (directory / name).read_text() for name in
            ('memory.current', 'memory.peak', 'memory.events', 'memory.pressure', 'memory.swap.current')}
    except (OSError, StopIteration) as exc:
        fields['own_cgroup_error'] = repr(exc)
    return fields


def stop_owned(child):
    if child is not None and child.poll() is None:
        try:
            os.killpg(child.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=5)


def main():
    os.umask(0o022)
    start = time.monotonic()
    raw_plan = (HERE / 'BUILD_PLAN_V2.json').read_bytes()
    assert len(sys.argv) == 2 and sha(raw_plan) == sys.argv[1]
    plan = json.loads(raw_plan)
    assert sha(Path(__file__).read_bytes()) == plan['runner_sha256']
    output = HERE / 'build-qualification-v2'
    output.mkdir(mode=0o700, exist_ok=False)
    report = {'schema': 'hepta.runtime.all-cost-owner-build.v1', 'status': 'RUNNING',
              'plan_sha256': sha(raw_plan), 'commands': [], 'resource_samples': [], 'phase': 'preflight',
              'model_training_calls': 0, 'scientific_checkpoint_quality_calls': 0,
              'production_deployment': False, 'normal_release_qualified': False,
              'qualification_build_profile': plan['profile'], 'host': 'rog'}
    source_check = None

    def save():
        (output / 'RESULT.json').write_bytes(encoded(report))

    save()
    try:
        raw = (HERE / 'PREPARATION_RESULT.json').read_bytes()
        assert sha(raw) == plan['preparation_result_sha256']
        preparation = json.loads(raw)
        assert preparation['status'] == 'PREPARED' and preparation['qualified_numerical_sources_unchanged']
        assert preparation['owner_implementation_sha256'] == plan['owner_implementation_sha256']
        manifest_raw = (HERE / 'SOURCE_MANIFEST.json').read_bytes()
        assert sha(manifest_raw) == plan['source_manifest_sha256'] == preparation['source_manifest_sha256']
        manifest = json.loads(manifest_raw)
        assert len(manifest) == 759
        prior_pin = plan['inherited_qualification']
        prior_raw = Path(prior_pin['result_path']).read_bytes()
        assert sha(prior_raw) == prior_pin['result_sha256']
        prior = json.loads(prior_raw)
        old_plan_raw = Path(prior_pin['plan_path']).read_bytes()
        assert sha(old_plan_raw) == prior_pin['plan_sha256']
        old_plan = json.loads(old_plan_raw)
        assert prior['status'] == 'FAIL' and prior['phase'] == 'nextest-nodefault'
        assert prior['final_identity_errors'] == [] and prior['commands'][-1]['owned_child_reaped']
        assert prior['commands'][-1]['exit_code'] == 100
        log = Path(prior_pin['nextest_stderr_path']).read_bytes()
        assert sha(log) == prior_pin['nextest_stderr_sha256']
        assert log.count(b'QuotaExceeded') == 55 and b'88 tests run: 33 passed, 55 failed' in log
        for key in ('profile', 'cached_tool_inputs', 'resource_gate', 'memory_max_bytes',
                    'cpu_quota_percent', 'owner_implementation_sha256', 'source_manifest_sha256'):
            assert old_plan[key] == plan[key], key
        expected_commands = json.loads(json.dumps(old_plan['commands'][2:]))
        expected_commands[0]['expected_tests'] = 88
        assert plan['commands'] == expected_commands
        assert {k:v for k,v in plan['environment'].items() if k != 'TMPDIR'} == old_plan['environment']
        completed = prior['commands'][:2]
        assert [c['label'] for c in completed] == ['rustfmt', 'clippy-nodefault']
        assert all(c['exit_code'] == 0 and c['owned_child_reaped'] for c in completed)
        report['inherited_completed_commands'] = completed
        report['inherited_qualification_result_sha256'] = sha(prior_raw)
        report['inherited_failure_preserved'] = True
        source = HERE / 'source'

        def source_check():
            for name, pin in manifest.items():
                p = source / name
                assert p.is_file() and not p.is_symlink() and p.stat().st_size == pin['bytes']
                assert file_hash(p) == pin['sha256'], name
            assert not ({str(p.relative_to(source)) for p in source.rglob('*.rs')} - set(manifest))

        source_check()
        for pin in plan['cached_tool_inputs'].values():
            p = Path(pin['path'])
            assert p.stat().st_size == pin['bytes'] and file_hash(p) == pin['sha256']
        report['source_manifest_sha256'] = sha(manifest_raw)
        report['source_file_count'] = len(manifest)
        report['owner_implementation_sha256'] = preparation['owner_implementation_sha256']
        env = dict(os.environ, **plan['environment'])
        target = Path(plan['target_cache'])
        env.update(CARGO_HOME=plan['cargo_home'], CARGO_TARGET_DIR=str(target),
                   PATH=plan['tool_path'] + ':' + os.environ.get('PATH', ''))
        assert not Path(plan['cargo_home'], 'config.toml').exists()
        assert not (HERE / '.cargo').exists() and not (source / '.cargo').exists()
        temporary = Path(plan['environment']['TMPDIR'])
        assert temporary == HERE / 'tmp-qualification-v2'
        temporary.mkdir(mode=0o700, exist_ok=False)
        assert temporary.stat().st_dev == HERE.stat().st_dev
        assert temporary.stat().st_mode & 0o777 == 0o700
        probe = temporary / 'write-fsync-probe'
        with probe.open('xb') as stream:
            stream.write(bytes(65536)); stream.flush(); os.fsync(stream.fileno())
        assert probe.stat().st_size == 65536
        probe.unlink()
        report['temporary_directory'] = {'path': str(temporary), 'same_output_filesystem': True,
            'write_fsync_probe_bytes': 65536, 'probe_removed': True,
            'unchanged_test_filter_actual_count': 88, 'prior_expected_count_was': 87}
        deadline = start + plan['internal_deadline_seconds']
        gate = plan['resource_gate']
        for stage in plan['commands']:
            source_check()
            report['phase'] = stage['label']
            sample = dict(memory(), stage=stage['label'])
            report['resource_samples'].append(sample)
            report['disk_free_before_stage'] = shutil.disk_usage(HERE).free
            save()
            assert report['disk_free_before_stage'] >= plan['disk_free_minimum_bytes']
            assert sample['MemAvailable'] >= gate['stage_admission_memory_available_bytes']
            assert sample['memory_full_avg10'] <= gate['maximum_full_psi_avg10_percent']
            began = time.monotonic()
            before_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
            stdout, stderr = output / (stage['label'] + '.stdout'), output / (stage['label'] + '.stderr')
            child, first_error = None, None
            command = {'label': stage['label'], 'argv': stage['argv']}
            report['commands'].append(command)
            with stdout.open('xb') as o, stderr.open('xb') as e:
                try:
                    child = subprocess.Popen(stage['argv'], cwd=source, env=env, stdout=o, stderr=e, start_new_session=True)
                    last_sample, violation_start = began, None
                    while child.poll() is None:
                        now = time.monotonic()
                        assert now < deadline and now - began < stage['maximum_seconds'], 'command deadline'
                        if now - last_sample >= gate['sample_seconds']:
                            sample = dict(memory(), stage=stage['label'])
                            report['resource_samples'].append(sample)
                            violation = sample['MemAvailable'] < gate['abort_memory_available_bytes'] or sample['memory_full_avg10'] > gate['maximum_full_psi_avg10_percent']
                            violation_start = (violation_start if violation_start is not None else now) if violation else None
                            assert violation_start is None or now - violation_start < gate['sustained_violation_seconds'], 'host memory/PSI abort'
                            assert shutil.disk_usage(HERE).free >= plan['disk_free_minimum_bytes'], 'disk reserve abort'
                            assert stdout.stat().st_size + stderr.stat().st_size <= 32 * 1024**2, 'log budget'
                            last_sample = now
                            save()
                        time.sleep(0.25)
                    code = child.wait()
                except BaseException as exc:
                    first_error = repr(exc)
                    raise
                finally:
                    stop_owned(child)
                    command.update(exit_code=child.returncode if child is not None else None,
                                   owned_child_reaped=child is not None and child.poll() is not None,
                                   first_error=first_error, wall_seconds=time.monotonic() - began)
                    command['stdout_sha256'], command['stderr_sha256'] = file_hash(stdout), file_hash(stderr)
                    after_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
                    command['child_cpu_seconds'] = after_cpu.ru_utime + after_cpu.ru_stime - before_cpu.ru_utime - before_cpu.ru_stime
                    save()
            assert code == 0, stage['label'] + ' failed'
            if 'expected_tests' in stage:
                text = stdout.read_text(errors='replace') + stderr.read_text(errors='replace')
                count = len(re.findall(r'^\s*PASS\s*\[', text, re.MULTILINE))
                assert count == stage['expected_tests'], (stage['label'], count, stage['expected_tests'])
                command['verified_pass_count'] = count
            save()
        source_check()
        executable = target / 'debug/hepta-runtime'
        binary_raw_hash = file_hash(executable)
        qualified = HERE / 'qualified-cli-v2'
        qualified.mkdir(mode=0o700, exist_ok=False)
        copy = qualified / 'hepta-runtime'
        with executable.open('rb') as src, copy.open('xb') as dst:
            shutil.copyfileobj(src, dst, length=65536)
        copy.chmod(0o700)
        assert file_hash(copy) == file_hash(executable) == binary_raw_hash and copy.stat().st_nlink == 1
        report['binary'] = {'path': str(copy), 'bytes': copy.stat().st_size, 'sha256': binary_raw_hash}
        report['test_binaries'] = [{'path': str(p), 'bytes': p.stat().st_size, 'sha256': file_hash(p)}
            for p in sorted((target / 'debug/deps').glob('*')) if p.is_file() and '.' not in p.name
            and p.name.startswith(('hepta_runtime-', 'weight_forward_external-')) and os.access(p, os.X_OK)]
        report.update(status='PASS', phase='complete')
    except BaseException as exc:
        report.update(status='FAIL', error=repr(exc), traceback=traceback.format_exc())
    finally:
        errors = []
        try:
            if source_check is not None:
                source_check()
            assert (HERE / 'BUILD_PLAN_V2.json').read_bytes() == raw_plan
            for pin in plan['cached_tool_inputs'].values():
                p = Path(pin['path'])
                assert p.stat().st_size == pin['bytes'] and file_hash(p) == pin['sha256']
            assert not Path(plan['cargo_home'], 'config.toml').exists()
        except BaseException as exc:
            errors.append(repr(exc))
        report['final_identity_errors'] = errors
        if errors:
            report['status'] = 'FAIL'
        report['resource_samples'].append(dict(memory(), stage='final'))
        report['wall_seconds'] = time.monotonic() - start
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        report['maximum_child_rss_kib'] = usage.ru_maxrss
        save()
        print(json.dumps({k: report.get(k) for k in ('status', 'phase', 'error', 'wall_seconds', 'binary')}, sort_keys=True))
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
