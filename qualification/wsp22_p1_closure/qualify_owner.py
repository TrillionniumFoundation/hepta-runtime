# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Focused local guard checks; not a Rust run or resource qualification."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def require(value, message):
    if not value:
        raise RuntimeError(message)


def refused(function):
    try:
        function()
    except (RuntimeError, ValueError):
        return
    raise RuntimeError('negative control was accepted')


def main():
    require(not sys.flags.optimize, 'qualification requires nonoptimized Python')
    started = time.monotonic()
    owner = module('target23_owner_under_test', ROOT / 'target23_owner.py')
    C = module('original_ci_common_under_test', ROOT / 'original_controls/ci_control_common.py')
    boundary = module('original_source_boundary_under_test', ROOT / 'original_controls/source_byte_boundary.py')
    required = json.loads((ROOT / 'PREPARE_PLAN.original.json').read_text())['libtest_inventory']['required_exact_names']
    cases = []

    def case(name, function):
        function()
        cases.append({'case': name, 'passed': True})

    def inventory_positive():
        listing = '\n'.join(name + ': test' for name in required + ['other::existing_test']) + '\n'
        actual = owner.parse_inventory(listing, required)
        require(actual['actual_total_names'] == 24 and actual['required_present_once'] == 23,
                'complete inventory counts')

    case('complete_inventory_records_actual_count', inventory_positive)
    listing = '\n'.join(name + ': test' for name in required)
    case('duplicate_inventory_name_rejected',
         lambda: refused(lambda: owner.parse_inventory(listing + '\n' + required[0] + ': test', required)))
    case('missing_exact_target_rejected',
         lambda: refused(lambda: owner.parse_inventory('\n'.join(name + ': test' for name in required[:-1]), required)))
    case('unparsed_inventory_output_rejected',
         lambda: refused(lambda: owner.parse_inventory(listing + '\nopaque truncated output', required)))

    with tempfile.TemporaryDirectory(prefix='wsp22-target23-guards-', dir='/dev/shm') as tmp:
        temp = Path(tmp)
        cgroup = temp / 'cgroup'
        cgroup.mkdir()
        values = {'memory.max': str(6 * owner.GIB), 'cpu.max': '100000 100000',
                  'memory.current': '17000', 'memory.peak': '23000',
                  'memory.events': 'low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n'}
        for name, content in values.items():
            (cgroup / name).write_text(content)
        case('exact_cgroup_fields_parsed_from_fixture',
             lambda: require(owner.cgroup_snapshot(cgroup)['memory_max_bytes'] == 6 * owner.GIB,
                             'expected cgroup bound'))
        for name, replacement, label in [('memory.max', 'max', 'unbounded_memory_rejected'),
                                         ('memory.max', str(7 * owner.GIB), 'larger_memory_cap_rejected'),
                                         ('cpu.max', '200000 100000', 'larger_CPU_quota_rejected')]:
            (cgroup / name).write_text(replacement)
            case(label, lambda: refused(lambda: owner.cgroup_snapshot(cgroup)))
            (cgroup / name).write_text(values[name])

        source = temp / 'source'
        source.mkdir()
        (source / '.git').mkdir()
        (source / 'src').mkdir()
        old = b'unchanged old source\n'
        new = b'new reviewed helper\n'
        (source / 'src/old.rs').write_bytes(old)
        (source / 'src/new.rs').write_bytes(new)
        original = {'src/old.rs': {'mode': '100644', 'git_blob': '1' * 40, **C.pin(old)}}
        expected = {'src/old.rs': {'path': 'src/old.rs', **C.pin(old)},
                    'src/new.rs': {'path': 'src/new.rs', **C.pin(new)}}

        def git_result(argv, **kwargs):
            args = argv[3:]
            if args == ['rev-parse', 'HEAD', 'HEAD^{tree}']:
                stdout = (owner.HEAD + '\n' + owner.TREE + '\n').encode()
            elif args == ['ls-files', '-v', '-z']:
                stdout = b'H src/old.rs\0'
            elif args == ['ls-files', '--stage', '-z']:
                stdout = ('100644 ' + '1' * 40 + ' 0\tsrc/old.rs\0').encode()
            else:
                raise RuntimeError('unexpected source guard subprocess')
            return SimpleNamespace(returncode=0, stdout=stdout, stderr=b'')

        previous = owner.SOURCE
        owner.SOURCE = source
        try:
            with patch.object(owner.subprocess, 'run', side_effect=git_result):
                guard = lambda: owner.source_guard(C, boundary, expected, original)
                case('regular_source_and_mocked_fixed_index_accept',
                     lambda: require(guard()['files'] == 2, 'source fixture membership'))
                (source / 'src/old.rs').write_bytes(old + b'changed')
                case('changed_original_source_bytes_rejected', lambda: refused(guard))
                (source / 'src/old.rs').write_bytes(old)
                (source / 'extra.rs').write_text('unapproved source')
                case('unapproved_source_member_rejected', lambda: refused(guard))
                (source / 'extra.rs').unlink()
                outside = temp / 'outside'
                outside.mkdir()
                (source / 'target').symlink_to(outside, target_is_directory=True)
                case('target_directory_symlink_rejected_before_build', lambda: refused(guard))
                (source / 'target').unlink()
                (source / 'src/old.rs').chmod(0o700)
                case('changed_source_executable_mode_rejected', lambda: refused(guard))
                (source / 'src/old.rs').chmod(0o600)
                wrong = {name: {**row, 'git_blob': '2' * 40} for name, row in original.items()}
                case('changed_full_original_Git_index_rejected',
                     lambda: refused(lambda: owner.source_guard(C, boundary, expected, wrong)))
                # Exercise a real intermediate symlink, independent of Git mocks.
                (source / 'src').rename(source / 'held-src')
                (source / 'src').symlink_to(source / 'held-src', target_is_directory=True)
                case('intermediate_source_symlink_rejected', lambda: refused(guard))
        finally:
            owner.SOURCE = previous

    def optimize_rejects_first():
        actual = subprocess.run([sys.executable, '-O', '-B', str(ROOT / 'target23_owner.py'), 'missing'],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=5, check=False)
        require(actual.returncode != 0 and b'OPTIMIZED_PYTHON_REFUSED' in actual.stderr,
                'optimized mode must fail before paths or execution')

    case('optimized_mode_fails_before_any_input_or_execution', optimize_rejects_first)
    result = {
        'schema': 'wsp22-p1-target23-owner-local-guard-checks.v1',
        'scope': 'Synthetic parser/cgroup fixtures and real temporary filesystem guards; mocked passive Git metadata. No Rust compiler, test ELF, actual cgroup allocation or model execution.',
        'passed': True, 'cases': cases, 'wall_seconds': time.monotonic() - started,
        'source_sha256': {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                          for name in ('target23_owner.py', 'qualify_owner.py',
                                       'original_controls/ci_control_common.py',
                                       'original_controls/source_byte_boundary.py')},
        'target23_pass_claimed': False, 'full_CI_pass_claimed': False,
    }
    output = ROOT / 'owner_guard_checks.json'
    with output.open('x') as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write('\n')
    print(json.dumps({'passed': True, 'cases': len(cases), 'output': str(output),
                      'wall_seconds': result['wall_seconds']}))


if __name__ == '__main__':
    main()
