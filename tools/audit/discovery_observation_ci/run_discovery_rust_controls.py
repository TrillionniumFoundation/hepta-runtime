"""Run the fixed Rust discovery controls under a separate finite CI owner."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import traceback

ROOT = Path(__file__).resolve().parent


def write(path, value):
    with path.open('x') as output:
        json.dump(value, output, indent=2, sort_keys=True)
        output.write('\n')
        output.flush()
        os.fsync(output.fileno())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--profile', choices=('default', 'c703-native-v1'), required=True)
    parser.add_argument('--features', choices=('all', 'no-default'), required=True)
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    output = args.output.resolve(strict=True)
    assert not output.is_relative_to(source)
    binding_raw = (ROOT / 'SOURCE_BINDING.json').read_bytes()
    binding = json.loads(binding_raw)
    assert binding['rust_version'] == '1.95.0' and binding['nextest_version'] == '0.9.137'
    assert args.profile in binding['contract_profiles'] and args.features in binding['feature_modes']
    assert os.environ['HEPTA_HIA_BUILD_CONTRACT_PROFILE'] == args.profile
    environment = os.environ.copy()
    environment.update(CARGO_TERM_COLOR='never', CARGO_BUILD_JOBS='1', CARGO_INCREMENTAL='0',
                       CARGO_PROFILE_DEV_DEBUG='0', CARGO_PROFILE_TEST_DEBUG='0')
    phases = []
    result = {'schema': 'runtime.discovery-selected-rust-controls.v1', 'passed': False,
              'profile': args.profile, 'features': args.features,
              'source_commit': binding['source_commit'],
              'source_tree': binding['source_tree'], 'automatic_retries': 0,
              'binding_sha256': hashlib.sha256(binding_raw).hexdigest(),
              'full_unfiltered_suite_passed': False,
              'installed_hia_entry_diagnostic': False,
              'generated_hia_target_execution': False}
    started = time.monotonic_ns()

    def run(name, command):
        phase = {'name': name, 'command': command, 'started_ns': time.monotonic_ns()}
        write(output / (name + '-started.json'), phase)
        with (output / (name + '.log')).open('xb') as log:
            completed = subprocess.run(command, cwd=source, env=environment,
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, check=False)
            log.flush()
            os.fsync(log.fileno())
        phase.update(returncode=completed.returncode, elapsed_ns=time.monotonic_ns() - phase['started_ns'])
        phases.append(phase)
        write(output / (name + '-completed.json'), phase)
        if completed.returncode:
            raise RuntimeError('fixed Rust control failed: ' + name)
        return (output / (name + '.log')).read_text()

    try:
        commit = run('source-head', ['git', 'rev-parse', 'HEAD']).strip()
        assert commit == binding['source_commit']
        tree = run('source-tree', ['git', 'rev-parse', 'HEAD^{tree}']).strip()
        assert tree == binding['source_tree']
        assert not run('source-clean', ['git', 'status', '--porcelain', '--untracked-files=all'])
        rustc = run('rustc-version', ['rustc', '+1.95.0', '--version'])
        cargo = run('cargo-version', ['cargo', '+1.95.0', '--version'])
        nextest = run('nextest-version', ['cargo', '+1.95.0', 'nextest', '--version'])
        assert rustc.startswith('rustc 1.95.0 ') and cargo.startswith('cargo 1.95.0 ')
        assert re.search(r'\bcargo-nextest 0\.9\.137\b', nextest)
        run('format', ['cargo', '+1.95.0', 'fmt', '--all', '--', '--check'])
        feature = '--all-features' if args.features == 'all' else '--no-default-features'
        command = ['cargo', '+1.95.0', 'nextest', 'run', '--locked', '--all-targets', feature,
                   '--test-threads', '1', '--retries', '0', '--no-fail-fast',
                   '-E', binding['filter']]
        log = run('selected-tests', command)
        passed_lines = [line for line in log.splitlines() if re.match(r'^\s*PASS\s+', line)]
        required = {}
        for name in binding['required_tests']:
            rows = [line for line in passed_lines if re.search(r'::' + re.escape(name) + r'\s*$', line)]
            assert len(rows) == 1, ('required original test not observed exactly once', name, rows)
            required[name] = rows[0]
        assert len(required) == 7
        result.update(passed=True, required_tests=required, observed_pass_lines=len(passed_lines))
    except BaseException:
        result['error'] = traceback.format_exc()
    finally:
        result.update(phases=phases, elapsed_ns=time.monotonic_ns() - started)
        write(output / 'RUST_CONTROLS.json', result)
    print(json.dumps({key: value for key, value in result.items() if key not in ('phases', 'required_tests')}, sort_keys=True))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
