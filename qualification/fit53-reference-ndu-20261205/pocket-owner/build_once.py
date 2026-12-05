"""Bounded qualification of the complete Runtime, using an isolated target."""
from pathlib import Path
import hashlib
import json
import os
import re
import resource
import shutil
import subprocess
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def main():
    os.umask(0o077)
    started = time.monotonic()
    plan_raw = (HERE / 'BUILD_PLAN.json').read_bytes()
    assert len(sys.argv) == 2 and sha(plan_raw) == sys.argv[1]
    plan = json.loads(plan_raw)
    assert sha(Path(__file__).read_bytes()) == plan['runner_sha256']
    output = HERE / 'build-qualification-v1'
    output.mkdir(mode=0o700, exist_ok=False)
    report = {'schema': 'hepta.runtime.ndu-full-owner-build.v1', 'status': 'RUNNING',
              'phase': 'preflight', 'plan_sha256': sha(plan_raw), 'commands': [],
              'model_training_calls': 0, 'scientific_checkpoint_quality_calls': 0,
              'production_deployment': False, 'normal_release_qualified': False,
              'host': 'pocket4', 'qualification_build_profile': plan['profile']}

    def save():
        (output / 'RESULT.json').write_bytes(encoded(report))

    save()
    try:
        preparation_raw = (HERE / 'PREPARATION_RESULT.json').read_bytes()
        assert sha(preparation_raw) == plan['preparation_result_sha256']
        preparation = json.loads(preparation_raw)
        assert preparation['status'] == 'PREPARED'
        manifest_raw = (HERE / 'SOURCE_MANIFEST_FINAL.json').read_bytes()
        assert sha(manifest_raw) == plan['source_manifest_sha256']
        manifest = json.loads(manifest_raw)
        source = HERE / 'source'

        def source_check():
            for name, pin in manifest.items():
                raw = (source / name).read_bytes()
                assert sha(raw) == pin['sha256'] and len(raw) == pin['bytes'], name

        source_check()
        tool = preparation['nextest_binary']
        assert sha(Path(tool['path']).read_bytes()) == tool['sha256']
        assert sha((HERE / 'cargo-home/config.toml').read_bytes()) == preparation['isolated_cargo_config_sha256']
        report['owner_implementation_sha256'] = preparation['owner_implementation_sha256']
        report['source_manifest_sha256'] = sha(manifest_raw)
        report['source_file_count'] = len(manifest)
        report['disk_free_before'] = shutil.disk_usage(HERE).free
        mem = {line.split(':')[0]: int(line.split()[1]) * 1024
               for line in Path('/proc/meminfo').read_text().splitlines()
               if line.startswith(('MemAvailable:', 'MemTotal:'))}
        report['memory_before'] = mem
        assert report['disk_free_before'] >= plan['disk_free_minimum_bytes']
        assert mem['MemAvailable'] >= plan['memory_available_minimum_bytes']
        target = HERE / 'target'
        assert not target.exists()
        env = dict(os.environ, **plan['environment'])
        env.update(CARGO_HOME=str(HERE / 'cargo-home'), CARGO_TARGET_DIR=str(target),
                   PATH=str(HERE / 'tooling/bin') + ':' + str(Path.home() / '.cargo/bin') + ':' + os.environ.get('PATH', ''))
        deadline = started + plan['internal_deadline_seconds']
        for stage in plan['commands']:
            report['phase'] = stage['label']
            save()
            command_started = time.monotonic()
            before_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
            stdout_path = output / (stage['label'] + '.stdout')
            stderr_path = output / (stage['label'] + '.stderr')
            timeout = min(stage['maximum_seconds'], max(1, deadline - time.monotonic()))
            with stdout_path.open('xb') as stdout, stderr_path.open('xb') as stderr:
                p = subprocess.Popen(stage['argv'], cwd=source, env=env, stdout=stdout, stderr=stderr)
                try:
                    code = p.wait(timeout=timeout)
                except BaseException:
                    if p.poll() is None:
                        p.kill()
                    p.wait(timeout=10)
                    raise
            after_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
            streams = [stdout_path.read_bytes(), stderr_path.read_bytes()]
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
        assert executable.is_file() and os.access(executable, os.X_OK)
        preserved = HERE / 'qualified-cli-v1'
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
        r = resource.getrusage(resource.RUSAGE_CHILDREN)
        report['rusage'] = {'user_seconds': r.ru_utime, 'system_seconds': r.ru_stime,
                            'peak_child_rss_kib': r.ru_maxrss}
        save()
        print(json.dumps({k: report.get(k) for k in ('status', 'phase', 'error', 'wall_seconds', 'binary')}, sort_keys=True))
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    sys.exit(main())
