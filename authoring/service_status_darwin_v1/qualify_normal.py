#!/usr/bin/env python3
"""Run the original fresh default entry on an explicitly identified source tree."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
import traceback

PIN = lambda path: {'bytes': path.stat().st_size,
                    'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
WRITE = lambda path, value: path.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'service-hepta', 'service-cold', 'bootstrap',
                 'darwin-helper-archive', 'output', 'invocation', 'tmpdir'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--expected-head', required=True)
    parser.add_argument('--expected-tree', required=True)
    parser.add_argument('--allow-unpublished', action='store_true',
                        help='Explicit private-source development; never qualifies a published head')
    args = parser.parse_args()
    os.umask(0o022)
    root = args.runtime.resolve(strict=True)
    for name in ('hepta', 'service_hepta', 'service_cold', 'bootstrap', 'darwin_helper_archive', 'tmpdir'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    output, evidence = args.output.absolute(), args.invocation.absolute()
    assert not output.exists() and not evidence.exists() and output != evidence
    assert args.tmpdir.is_dir()
    # The parent source check also creates physical temporary source views.
    os.environ['TMPDIR'] = str(args.tmpdir)
    assert re.fullmatch('[0-9a-f]{40}', args.expected_head)
    assert re.fullmatch('[0-9a-f]{40}', args.expected_tree)
    evidence.mkdir(mode=0o700)
    git = lambda *argv: subprocess.check_output(
        ['/usr/bin/git', '--no-replace-objects', '-C', str(root), *argv], text=True).strip()

    def identity():
        return {'head': git('rev-parse', 'HEAD'), 'tree': git('rev-parse', 'HEAD^{tree}'),
                'tracked_status': git('status', '--porcelain=v1', '--untracked-files=no')}

    initial = identity()
    assert initial['head'] == args.expected_head and initial['tree'] == args.expected_tree
    assert args.allow_unpublished or initial['tracked_status'] == '', 'published qualification requires a clean tree'
    binding = json.loads((root / 'native/runtime_mcp_sources.json').read_bytes())
    names = set(binding['sources']) | {'native/runtime_mcp_sources.json',
        '.github/scripts/hia_native_prepare.py', '.github/scripts/test_hia_native_prepare.py'}
    source = {name: {**PIN(root / name), 'mode': (root / name).stat().st_mode & 0o777}
              for name in sorted(names)}
    assert all(PIN(root / name) == expected for name, expected in binding['sources'].items())
    profile_paths = [args.bootstrap / 'bootstrap.json', args.bootstrap / 'B0.so',
        args.bootstrap / 'B1.image.bin', args.bootstrap / 'B2.image.bin', args.bootstrap / 'B3.image.bin',
        args.darwin_helper_archive, args.service_cold, Path(sys.executable).resolve(strict=True)]
    profile = {str(path): PIN(path) for path in profile_paths}
    command = [sys.executable, '-I', '-S', '-B', str(root / 'scripts/hia_native_runtime_mcp_build.py'),
        '--hepta', str(args.hepta), '--service-hepta', str(args.service_hepta),
        '--service-cold', str(args.service_cold), '--bootstrap', str(args.bootstrap),
        '--darwin-helper-archive', str(args.darwin_helper_archive), '--output', str(output)]
    environment = dict(os.environ, TMPDIR=str(args.tmpdir), LC_ALL='C', LANG='C', PATH='/usr/bin:/bin')
    report = {'schema': 'hepta.runtime.service-darwin.fresh-normal-invocation.v1', 'status': 'RUNNING',
        'source_identity': initial, 'source_inputs': source, 'profile_inputs': profile,
        'command': command, 'environment': {name: environment[name] for name in ('TMPDIR', 'LC_ALL', 'LANG', 'PATH')},
        'outer_seconds': 900, 'module_reuse': False, 'unpublished_source_candidate': args.allow_unpublished,
        'public_route_qualified': False, 'whole_runtime_replaced': False, 'darwin_full_selfhost_qualified': False}
    WRITE(evidence / 'RESULT.json', report)
    started = time.monotonic()
    try:
        sys.path.insert(0, str(root / 'scripts'))
        import public_nine_build
        report['source_check'] = public_nine_build.source_check(root)
        assert len(public_nine_build.MEMBERS) == 158 and len(public_nine_build.EXTRA) == 135
        WRITE(evidence / 'RESULT.json', report)
        with (evidence / 'stdout').open('xb') as stdout, (evidence / 'stderr').open('xb') as stderr:
            child = subprocess.Popen(command, stdout=stdout, stderr=stderr, env=environment, start_new_session=True)
            report['owned_pid'] = child.pid
            WRITE(evidence / 'RESULT.json', report)
            try:
                code = child.wait(timeout=900)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                report['returncode'] = child.wait(timeout=3)
                report['timed_out'] = True
                raise
        report['returncode'] = code
        assert code == 0, 'original normal build failed'
        built = json.loads((output / 'BUILD.json').read_bytes())
        assert built['status'] == 'NATIVE_BUILD_PASS' and built['default_public_entrypoint'] is True
        assert (built['direct_hia_members'], built['physical_images'], built['runtime_hia_images'],
            built['fresh_member_compiles'], built['fresh_embedded_service_compiles'],
            built['fresh_service_helper_compiles'], built['admitted_darwin_hia_objects'],
            built['fresh_darwin_compiles_in_this_build']) == (158, 164, 335, 158, 64, 8, 3, 0)
        assert built['checked_reused_members'] == 0 and built['darwin_full_selfhost_qualified'] is False
        report['normal_build'] = PIN(output / 'BUILD.json')
        report['actual_elf'] = PIN(Path(built['elf']))
        assert report['actual_elf']['sha256'] == built['elf_sha256']
        report['status'] = 'FRESH_NORMAL_DARWIN_CANDIDATE_BUILD_PASS'
    except BaseException:
        report.update(status='FAIL', failure=traceback.format_exc())
    finally:
        report['elapsed_seconds'] = time.monotonic() - started
        try:
            report['source_inputs_unchanged'] = all(
                {**PIN(root / name), 'mode': (root / name).stat().st_mode & 0o777} == expected
                for name, expected in source.items())
            report['profile_inputs_unchanged'] = all(PIN(Path(name)) == expected for name, expected in profile.items())
            report['source_identity_unchanged'] = identity() == initial
            assert all(report[key] for key in ('source_inputs_unchanged', 'profile_inputs_unchanged', 'source_identity_unchanged'))
        except BaseException:
            report.update(status='FAIL', input_recheck_failure=traceback.format_exc())
        WRITE(evidence / 'RESULT.json', report)
    print(json.dumps({key: value for key, value in report.items()
                     if key not in ('source_inputs', 'source_check')}, sort_keys=True))
    return 0 if report['status'] == 'FRESH_NORMAL_DARWIN_CANDIDATE_BUILD_PASS' else 1


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    raise SystemExit(main())
