"""One explicit, resource-monitored full-owner test/build successor."""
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
PARENT = HERE.parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def memory():
    fields = {line.split(':')[0]: int(line.split()[1]) * 1024
              for line in Path('/proc/meminfo').read_text().splitlines()
              if line.startswith(('MemAvailable:', 'MemTotal:', 'SwapFree:'))}
    text = Path('/proc/pressure/memory').read_text()
    fields['memory_psi_raw'] = text
    fields['memory_full_avg10'] = float(next(
        word.split('=')[1] for line in text.splitlines() if line.startswith('full ')
        for word in line.split() if word.startswith('avg10=')))
    fields['monotonic_seconds'] = time.monotonic()
    try:
        group = next(line.split(':', 2)[2] for line in Path('/proc/self/cgroup').read_text().splitlines()
                     if line.startswith('0::'))
        root = Path('/sys/fs/cgroup') / group.lstrip('/')
        fields['own_cgroup'] = {name: (root / name).read_text()
                               for name in ['memory.current', 'memory.peak', 'memory.events',
                                            'memory.pressure', 'memory.swap.current']}
    except (OSError, StopIteration) as error:
        fields['own_cgroup_error'] = repr(error)
    return fields


def terminate_owned(process):
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)


def main():
    os.umask(0o077)
    started = time.monotonic()
    plan_raw = (HERE / 'BUILD_PLAN.json').read_bytes()
    assert len(sys.argv) == 2 and sha(plan_raw) == sys.argv[1]
    plan = json.loads(plan_raw)
    assert sha(Path(__file__).read_bytes()) == plan['runner_sha256']
    output = HERE / 'build-qualification'
    output.mkdir(mode=0o700, exist_ok=False)
    report = {'schema': 'hepta.runtime.ndu-full-owner-build.v3', 'status': 'RUNNING',
              'phase': 'preflight', 'plan_sha256': sha(plan_raw), 'commands': [],
              'resource_samples': [], 'model_training_calls': 0,
              'scientific_checkpoint_quality_calls': 0, 'production_deployment': False,
              'normal_release_qualified': False, 'host': 'pocket4',
              'qualification_build_profile': plan['profile'],
              'prior_failure_preserved': plan['prior_failure']}

    def save():
        (output / 'RESULT.json').write_bytes(encoded(report))

    save()
    try:
        old_raw = (PARENT / plan['prior_failure']['result_relative_path']).read_bytes()
        assert sha(old_raw) == plan['prior_failure']['result_sha256']
        prior = json.loads(old_raw)
        assert prior['status'] == 'FAIL'
        library = next(c for c in prior['commands'] if c['label'] == 'nextest-nodefault')
        assert library['exit_code'] == 0 and library['verified_pass_count'] == 78
        report['prior_library_qualification'] = {
            'actual_tests_passed': 78, 'whole_effect_owner_module_tests': 33,
            'source_manifest_sha256': prior['source_manifest_sha256'],
            'result_sha256': sha(old_raw), 'rerun_in_this_test_only_successor': False}
        previous_manifest_raw = (PARENT / 'edition-v2/SOURCE_MANIFEST.json').read_bytes()
        assert sha(previous_manifest_raw) == prior['source_manifest_sha256']
        previous_manifest = json.loads(previous_manifest_raw)
        source = HERE / 'source'
        manifest_raw = (HERE / 'SOURCE_MANIFEST.json').read_bytes()
        assert sha(manifest_raw) == plan['source_manifest_sha256']
        manifest = json.loads(manifest_raw)
        assert set(manifest) == set(previous_manifest)
        assert [name for name in manifest if manifest[name] != previous_manifest[name]] == [
            'tests/weight_forward_external.rs']
        report['production_and_lib_test_sources_unchanged_from_prior_78_test_run'] = True

        def source_check():
            for name, pin in manifest.items():
                raw = (source / name).read_bytes()
                assert len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], name

        source_check()
        preparation_raw = (PARENT / 'PREPARATION_RESULT.json').read_bytes()
        assert sha(preparation_raw) == plan['preparation_result_sha256']
        preparation = json.loads(preparation_raw)
        assert sha(Path(preparation['nextest_binary']['path']).read_bytes()) == preparation['nextest_binary']['sha256']
        assert sha((PARENT / 'cargo-home/config.toml').read_bytes()) == preparation['isolated_cargo_config_sha256']
        report['owner_implementation_sha256'] = preparation['owner_implementation_sha256']
        report['source_manifest_sha256'] = sha(manifest_raw)
        report['source_file_count'] = len(manifest)
        env = dict(os.environ, **plan['environment'])
        target = PARENT / 'target'
        env.update(CARGO_HOME=str(PARENT / 'cargo-home'), CARGO_TARGET_DIR=str(target),
                   PATH=str(PARENT / 'tooling/bin') + ':' + str(Path.home() / '.cargo/bin') + ':' + os.environ.get('PATH', ''))
        deadline = started + plan['internal_deadline_seconds']
        gate = plan['resource_gate']
        for stage in plan['commands']:
            report['phase'] = stage['label']
            sample = memory()
            sample['stage'] = stage['label']
            report['resource_samples'].append(sample)
            report['disk_free_before_stage'] = shutil.disk_usage(HERE).free
            save()
            assert report['disk_free_before_stage'] >= plan['disk_free_minimum_bytes']
            assert sample['MemAvailable'] >= gate['stage_admission_memory_available_bytes']
            assert sample['memory_full_avg10'] <= gate['maximum_full_psi_avg10_percent']
            command_started = time.monotonic()
            before_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
            out = output / (stage['label'] + '.stdout')
            err = output / (stage['label'] + '.stderr')
            timeout = min(stage['maximum_seconds'], max(1, deadline - command_started))
            violation_since = None
            next_sample = command_started
            with out.open('xb') as stdout, err.open('xb') as stderr:
                child = subprocess.Popen(stage['argv'], cwd=source, env=env,
                                         stdout=stdout, stderr=stderr, start_new_session=True)
                try:
                    while child.poll() is None:
                        now = time.monotonic()
                        if now - command_started > timeout:
                            raise TimeoutError(stage['label'])
                        if now >= next_sample:
                            sample = memory()
                            sample['stage'] = stage['label']
                            report['resource_samples'].append(sample)
                            violated = (sample['MemAvailable'] < gate['abort_memory_available_bytes']
                                        or sample['memory_full_avg10'] > gate['maximum_full_psi_avg10_percent'])
                            violation_since = (violation_since or now) if violated else None
                            save()
                            if violation_since is not None and now - violation_since >= gate['sustained_violation_seconds']:
                                raise RuntimeError('RESOURCE_ABORT: ' + json.dumps(sample, sort_keys=True))
                            next_sample = now + gate['sample_seconds']
                        time.sleep(0.25)
                    code = child.returncode
                finally:
                    terminate_owned(child)
            after_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
            streams = [out.read_bytes(), err.read_bytes()]
            assert all(len(raw) <= 32 * 1024 ** 2 for raw in streams)
            receipt = {'label': stage['label'], 'argv': stage['argv'], 'exit_code': code,
                       'wall_seconds': time.monotonic() - command_started,
                       'child_cpu_seconds': after_cpu.ru_utime + after_cpu.ru_stime - before_cpu.ru_utime - before_cpu.ru_stime,
                       'stdout_sha256': sha(streams[0]), 'stderr_sha256': sha(streams[1])}
            report['commands'].append(receipt)
            save()
            assert code == 0, (stage['label'], code)
            if 'expected_tests' in stage:
                text = (streams[0] + streams[1]).decode(errors='replace')
                match = re.search(r'Summary.*?([0-9]+) tests run: ([0-9]+) passed', text)
                assert match and int(match[1]) == int(match[2]) == stage['expected_tests'], (stage['label'], match.groups() if match else None)
                receipt['verified_pass_count'] = int(match[1])
        source_check()
        executable = target / 'debug/hepta-runtime'
        preserved = HERE / 'qualified-cli'
        preserved.mkdir(mode=0o700, exist_ok=False)
        shutil.copy2(executable, preserved / 'hepta-runtime')
        raw = executable.read_bytes()
        assert sha((preserved / 'hepta-runtime').read_bytes()) == sha(raw)
        report['binary'] = {'path': str(preserved / 'hepta-runtime'), 'bytes': len(raw), 'sha256': sha(raw)}
        report['test_binaries'] = [
            {'path': str(p), 'bytes': p.stat().st_size, 'sha256': sha(p.read_bytes())}
            for p in sorted((target / 'debug/deps').glob('*'))
            if p.is_file() and p.name.startswith(('hepta_runtime-', 'weight_forward_external-'))
            and '.' not in p.name and os.access(p, os.X_OK)]
        report.update(status='PASS', phase='completed', source_unchanged=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), traceback=traceback.format_exc())
    finally:
        report['wall_seconds'] = time.monotonic() - started
        report['resource_samples'].append(dict(memory(), stage='final'))
        r = resource.getrusage(resource.RUSAGE_CHILDREN)
        report['rusage'] = {'user_seconds': r.ru_utime, 'system_seconds': r.ru_stime,
                            'peak_child_rss_kib': r.ru_maxrss}
        save()
        print(json.dumps({k: report.get(k) for k in ('status', 'phase', 'error', 'wall_seconds', 'binary')}, sort_keys=True))
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    sys.exit(main())
