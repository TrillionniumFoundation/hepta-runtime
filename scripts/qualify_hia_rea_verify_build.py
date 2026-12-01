"""Execute and admit a fresh ordinary combined259 build at one exact commit.

This gate proves construction and source/image custody. Public MCP, generic
SSH, and the independently retained historical qualifications remain separate
gates; no historical or component result is promoted to a whole-runtime pass.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from hia_rea_verify_admission import admit_build, pin, read, require

COMPILER_COMMIT = 'd3e2c90173cf733e42b299d0c4274df4b593a12f'
COMPILER_TREE = '8d8b0fb8d015fb7edab302498bb9ed4c74ab6f49'
SHA40 = re.compile('[0-9a-f]{40}\\Z')


def git(root, value):
    return subprocess.check_output(['git', '-C', str(root), 'rev-parse', value], text=True).strip()


def write(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
    with path.open('wb') as stream:
        stream.write(raw)
    return pin(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'hepta', 'observer', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--subject-sha', required=True)
    parser.add_argument('--observer-sha', required=True)
    parser.add_argument('--event-sha', required=True)
    parser.add_argument('--invocation', required=True)
    args = parser.parse_args()
    for digest in (args.subject_sha, args.observer_sha, args.event_sha):
        require(SHA40.fullmatch(digest), 'observation commit identity is malformed')
    require(re.fullmatch('[A-Za-z0-9_.-]{1,160}', args.invocation), 'observation invocation is malformed')
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0, 'use isolated Python with assertions enabled')
    require(sys.implementation.name == 'cpython' and tuple(sys.version_info) == (3, 14, 4, 'final', 0),
            'this construction uses the exact qualified CPython 3.14.4')
    require(platform.system() == 'Linux' and platform.machine() == 'x86_64' and os.geteuid() != 0,
            'the ordinary native construction requires an unprivileged Linux x86-64 runner')
    source, hepta, observer = (p.resolve(strict=True) for p in (args.source, args.hepta, args.observer))
    output = args.output.absolute()
    require(not output.exists() and not output.is_relative_to(source), 'build evidence must be fresh outside source')
    output.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    report = dict(schema='hepta.runtime.rea-verify.fresh-native-build-observation.v1', status='RUNNING',
                  phase='source_identity', subject_commit=args.subject_sha, observer_commit=args.observer_sha,
                  event_commit=args.event_sha, invocation=args.invocation,
                  compiler_commit=COMPILER_COMMIT, compiler_tree=COMPILER_TREE,
                  public_mcp_qualified=False, generic_ssh_lifecycle_qualified=False,
                  independent_full_cold_qualified=False, historical_native_pass_transferred=False,
                  whole_runtime_replaced=False, old_path_removed=False,
                  original_inner_deadlines_changed=False, aggregate_process_timeout_added=False)

    def save():
        report['elapsed_seconds'] = time.monotonic() - started
        write(output / 'RESULT.json', report)

    save()
    try:
        require(git(source, 'HEAD') == args.subject_sha, 'actual subject checkout head differs')
        require(git(observer, 'HEAD') == args.observer_sha, 'actual observer checkout head differs')
        require(git(hepta, 'HEAD') == COMPILER_COMMIT and git(hepta, 'HEAD^{tree}') == COMPILER_TREE,
                'actual complete compiler checkout identity differs')
        report['subject_tree'] = git(source, 'HEAD^{tree}')
        report['observer_tree'] = git(observer, 'HEAD^{tree}')
        workflow = observer / '.github/workflows/hia-runtime-combined259.yml'
        workflow_raw = read(workflow)
        (output / 'observation-workflow.yml').write_bytes(workflow_raw)
        report['workflow'] = pin(workflow_raw)
        binding_raw = read(source / 'native/runtime_mcp_sources.json')
        (output / 'SOURCE_BINDING.json').write_bytes(binding_raw)
        report['source_binding'] = pin(binding_raw)
        report['source_count'] = len(json.loads(binding_raw)['sources'])
        (output / 'driver.py').write_bytes(read(Path(__file__)))
        report['driver'] = pin(read(Path(__file__)))
        report['interpreter'] = dict(version=sys.version, executable=str(Path(sys.executable).resolve(strict=True)),
                                     **pin(read(Path(sys.executable).resolve(strict=True))))
        report['phase'] = 'ordinary_native_build'
        command = [sys.executable, '-I', '-B', str(source / 'scripts/hia_native_runtime_mcp_build.py'),
                   '--source', str(source), '--hepta', str(hepta), '--output', str(output / 'native-build')]
        report['command'] = command
        save()
        process_started = time.monotonic()
        with (output / 'build.stdout').open('xb') as stdout, (output / 'build.stderr').open('xb') as stderr:
            # The original builders retain their actual process deadlines.
            # The only enclosing scheduling window is the unchanged CI 15m job.
            done = subprocess.run(command, cwd=source, stdin=subprocess.DEVNULL,
                                  stdout=stdout, stderr=stderr, check=False)
        report['process'] = dict(returncode=done.returncode, elapsed_seconds=time.monotonic() - process_started,
                                 stdout=pin(read(output / 'build.stdout')), stderr=pin(read(output / 'build.stderr')))
        save()
        require(done.returncode == 0, 'ordinary combined259 build failed; complete process streams retained')
        normal_raw = read(output / 'native-build/BUILD.json')
        normal = json.loads(normal_raw)
        require(normal['schema'] == 'hepta.runtime.public-rea-verify.build.v1'
                and normal['status'] == 'NATIVE_BUILD_PASS', 'ordinary combined259 build receipt differs')
        require(normal['direct_hia_members'] == 165 and normal['physical_images'] == 173
                and normal['runtime_hia_images'] == 271 and normal['fresh_member_compiles'] == 165
                and normal['runtime_mechanical_images'] == 3 and normal['runtime_total_images'] == 274
                and normal['source_unregistered_route_count'] == 113
                and normal['checked_reused_members'] == 0 and normal['fresh_packed_member_compiles'] == 8
                and normal['bootstrap_reused'] is False and normal['fresh_hia_link_and_pack'] is True,
                'the complete normal graph was not freshly constructed')
        report['phase'] = 'complete_actual_build_admission'
        report['normal_build_report'] = pin(normal_raw)
        save()
        admission = admit_build(source, Path(normal['manifest']))
        require(admission['manifest']['sha256'] == normal['manifest_sha256']
                and admission['elf'] == dict(bytes=normal['elf_bytes'], sha256=normal['elf_sha256'])
                and admission['source_binding_sha256'] == report['source_binding']['sha256'],
                'normal command and independently admitted actual graph differ')
        report['actual_build_admission'] = write(output / 'ADMISSION.json', admission)
        require(read(source / 'native/runtime_mcp_sources.json') == binding_raw
                and read(workflow) == workflow_raw and git(source, 'HEAD') == args.subject_sha,
                'observation source changed during actual native construction')
        report.update(status='REA_VERIFY_NATIVE_BUILD_PASS', phase='native_construction_complete',
                      direct_members=165, physical_images=173, runtime_hia_images=271,
                      runtime_mechanical_images=3, runtime_total_images=274,
                      actual_public_binary=admission['elf_path'], actual_public_binary_pin=admission['elf'])
        save()
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        write(output / 'FAILURE.json', dict(error=repr(error), traceback=traceback.format_exc()))
        save()
        raise
    print(json.dumps({k: report[k] for k in ('status', 'subject_commit', 'observer_commit', 'runtime_hia_images',
                                           'public_mcp_qualified', 'historical_native_pass_transferred')}, sort_keys=True))


if __name__ == '__main__':
    main()
