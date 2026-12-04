#!/usr/bin/env python3
"""Run a fixed actual-owner subset in an isolated Runtime source checkout."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time


FILTER = (
    'test(/^mcp::weight_artifact::/) | test(/^mcp::weight_guard_journal::/) | '
    'test(/^mcp::weight_atomic_publish_tests::/) | '
    'test(/^mcp::rea_files::rea_files_tests::/) | '
    'test(/^mcp::rea_evidence_file::checkpoint_order::tests::/)'
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--target-dir', type=Path, required=True)
    parser.add_argument('--toolchain-bin', type=Path, required=True)
    parser.add_argument('--cargo-nextest', type=Path, required=True)
    parser.add_argument('--source-manifest', type=Path, required=True)
    parser.add_argument('--receipt-prefix', type=Path, required=True)
    args = parser.parse_args()
    root = args.repo.resolve(strict=True)
    expected = json.loads(args.source_manifest.read_text())['hashes']
    names = sorted(set(expected) | {'Cargo.toml', 'Cargo.lock'})
    before = {name: sha(root / name) for name in names}
    assert all(before[name] == value for name, value in expected.items())
    common = ['--manifest-path', str(root / 'Cargo.toml'), '--locked',
              '--no-default-features', '--lib', '-E', FILTER]
    command = [str(args.cargo_nextest), 'nextest', 'run'] + common + [
        '--test-threads', '1', '--retries', '0', '--no-fail-fast',
        '--status-level', 'pass', '--failure-output', 'immediate-final']
    env = os.environ.copy()
    env['PATH'] = str(args.toolchain_bin) + ':' + env.get('PATH', '')
    env['RUSTC'] = str(args.toolchain_bin / 'rustc')
    env['CARGO_BUILD_JOBS'] = '2'
    env['CARGO_TARGET_DIR'] = str(args.target_dir)
    os.umask(0o022)
    log = args.receipt_prefix.with_suffix('.log')
    if log.exists() or args.receipt_prefix.with_suffix('.json').exists():
        raise ValueError('receipt paths already exist; preserve previous attempts')
    started = time.perf_counter()
    with log.open('x') as output:
        child = subprocess.Popen(command, cwd=root, env=env, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True, bufsize=1)
        for line in child.stdout:
            output.write(line)
            output.flush()
            print(line, end='', flush=True)
        code = child.wait()
    elapsed = time.perf_counter() - started
    listed = subprocess.run([str(args.cargo_nextest), 'nextest', 'list'] + common +
                            ['--message-format', 'json'], cwd=root, env=env,
                            capture_output=True, text=True)
    args.receipt_prefix.with_name(args.receipt_prefix.name + '-list.json').write_text(listed.stdout)
    binaries = []

    def visit(value):
        if isinstance(value, dict):
            for member in value.values():
                if (isinstance(member, str) and '/debug/deps/hepta_runtime-' in member
                        and Path(member).is_file() and os.access(member, os.X_OK)):
                    path = Path(member)
                    record = {'path': member, 'bytes': path.stat().st_size, 'sha256': sha(path)}
                    if record not in binaries:
                        binaries.append(record)
                else:
                    visit(member)
        elif isinstance(value, list):
            for member in value:
                visit(member)

    if listed.returncode == 0:
        visit(json.loads(listed.stdout))
    after = {name: sha(root / name) for name in names}
    text = log.read_text()
    summaries = [line.strip() for line in text.splitlines() if 'Summary [' in line]
    result = {
        'command': command, 'exit_code': code, 'elapsed_seconds': elapsed,
        'log_sha256': sha(log), 'summary_lines': summaries,
        'compiler': subprocess.check_output([str(args.toolchain_bin / 'rustc'), '--version'],
                                            text=True).strip(),
        'nextest': subprocess.check_output([str(args.cargo_nextest), 'nextest', '--version'],
                                           text=True).strip(),
        'features': 'no-default-features', 'source_before': before, 'source_after': after,
        'sources_unchanged': before == after, 'test_binary_listing_exit': listed.returncode,
        'test_binaries': binaries,
        'scope': 'actual artifact/cohort/guard journal, private reads, Darwin privacy and '
                 'portable sidecar tests; isolated source; no live service',
    }
    args.receipt_prefix.with_suffix('.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result), flush=True)
    assert before == after
    raise SystemExit(code)


if __name__ == '__main__':
    main()
