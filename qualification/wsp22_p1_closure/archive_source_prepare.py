# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Materialize a named Cargo input subset, then perform one format-only run.

The original c6 full tree has 12,085 files. This snapshot deliberately keeps
749 original CI-export source members plus five pinned missing Cargo inputs.
It is not a Git checkout or a full-source/full-CI qualification. The original
Cargo targets, files, profiles and feature contract are not edited.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
import signal
import sys
import time
import tomllib
import zipfile

ROOT = Path('/home/alex/wsp22-p1-archive-source-ef7f2d66edc9-v1')
PREVIOUS = Path('/home/alex/wsp22-p1-src-ef7f2d66edc9-v1')
OUT = ROOT / 'preparation'
SOURCE = ROOT / 'source'
TOOLCHAIN = Path('/home/alex/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin')
HEAD = 'c6e41dde28bf828823ee10dca7d09a13af836209'
TREE = 'b2f74989afa59b530c616415ab2c0ccdb759f019'
ARCHIVE_SHA = '1bc970312b4628101a38cf55a033e071f274b5992fd1c149fedab2a590097b20'
PUBLIC_MANIFEST_SHA = 'cabbcf5a9160aebac13f24ec824853f2357217a5bb97c876a3254090d7f2fb3c'
COMMON_SHA = '22804432703727c566367842f26d56897e3da2586568fad2f0e9c6b7ad956074'
PLAN_SHA = '4c2243a92c32424273f6e805b73f363b47031f4c20fd45605381c1730558e2e7'
SUPPLEMENTS = {
    'examples/native_output_probe.rs', 'examples/native_process_driver.rs',
    'tests/rea_evidence_checkpoint_http.py', 'tests/rea_model_session_http.py', 'README.md',
}


def need(ok, label):
    if not ok:
        raise RuntimeError(label)


def module(name, path, digest):
    need(hashlib.sha256(path.read_bytes()).hexdigest() == digest, 'PINNED_ORIGINAL_MODULE')
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def macro_inputs(blobs):
    rows = []
    for name, raw in sorted(blobs.items()):
        if not name.endswith('.rs') or name.startswith('vendor/'):
            continue
        source = raw.decode('utf-8')
        for match in re.finditer(r'\b(include_str|include_bytes|include)\s*!\s*\(', source):
            literal = re.match(r'\s*"([^"\\]*)"\s*,?\s*\)', source[match.end():])
            need(literal is not None, 'UNRESOLVED_REPOSITORY_INCLUDE_EXPRESSION')
            target = posixpath.normpath(posixpath.join(posixpath.dirname(name), literal.group(1)))
            need(target in blobs, 'MISSING_COMPILER_INCLUDE:' + target)
            rows.append({'caller': name, 'target': target})
    return rows


def main():
    need(not sys.flags.optimize, 'OPTIMIZED_PYTHON_REFUSED')
    need(len(sys.argv) == 2 and re.fullmatch('[0-9a-f]{64}', sys.argv[1]), 'PINNED_SUPPLEMENTS_SHA')
    need(os.geteuid() == 1000 and Path.home() == Path('/home/alex'), 'FIXED_POCKET4_OWNER')
    incoming = sys.stdin.buffer.read(1048577)
    need(len(incoming) <= 1048576 and hashlib.sha256(incoming).hexdigest() == sys.argv[1],
         'ACTUAL_SUPPLEMENT_PACKAGE_BYTES')
    C = module('archive_prepare_common', PREVIOUS / 'controls/ci_control_common.py', COMMON_SHA)
    packet = C.parse(incoming)
    need(packet['schema'] == 'wsp22-p1-c6-five-source-supplements.v1'
         and set(packet['files']) == SUPPLEMENTS, 'EXACT_FIVE_SOURCE_SUPPLEMENTS')
    os.umask(0o077)
    need(ROOT.parent.resolve(strict=True) == ROOT.parent, 'REAL_PRIVATE_PARENT')
    ROOT.mkdir(mode=0o700, exist_ok=False)
    OUT.mkdir(mode=0o700)
    SOURCE.mkdir(mode=0o700)
    C.save(ROOT, 'SUPPLEMENTS.original.json', incoming)
    C.save(ROOT, 'archive_source_prepare.py', Path(__file__).read_bytes())
    cpu = min(os.sched_getaffinity(0))
    C.initialize_owner(cpu, 300, 600, 1073741824, 4294967296)

    def deadline(_signal, _frame):
        raise TimeoutError('ARCHIVE_PREPARATION_600_SECOND_OWNER')

    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(600)
    started = time.monotonic()
    runner = None
    report = {
        'schema': 'wsp22-p1-archive-source-preparation.v1', 'status': 'RUNNING',
        'complete': False, 'source_commit': HEAD, 'source_tree': TREE,
        'source_domain': 'original-c6-Cargo-input-subset-754-plus-two-new-helpers',
        'is_full_c6_tree': False, 'is_git_checkout': False,
        'original_full_tree_files': 12085, 'original_source_subset_files': 754,
        'formatted_source_files_expected': 756,
        'host': 'pocket4', 'observed_nodename': os.uname().nodename,
        'archive_sha256': ARCHIVE_SHA, 'original_full_source_manifest_sha256': PUBLIC_MANIFEST_SHA,
        'prior_fetch_failure_result_sha256': '1786ef6c8f03314b500c751ce51eeadac932df23a562b4a99a7c2a6035dceeb0',
        'supplement_package_sha256': sys.argv[1], 'format_attempts_maximum': 1,
        'compiler_builds': 0, 'test_executions': 0, 'model_calls': 0,
        'Git_ref_changes': False, 'existing_checkout_written': False,
        'original_Cargo_files_or_profiles_changed': False,
        'preparation_only_metadata_target_directory': str(ROOT / 'metadata_target'),
        'future_qualification_target_cache_reused': False,
        'target23_pass_claimed': False, 'full_CI_19_gate_pass_claimed': False,
        'resource_contract': {'CPUQuota_percent': 100, 'H_MemoryMax_bytes': 1073741824,
                              'owner_wall_seconds': 600, 'H_outer_wall_seconds': 660,
                              'initial_memory_bytes': 1610612736,
                              'initial_disk_bytes': 17179869184},
        'errors': [], 'runs': [],
    }
    try:
        report['resources_before'] = {'memory_available_bytes': C.memory_available(),
                                      'free_disk_bytes': shutil.disk_usage(ROOT).free}
        need(report['resources_before']['memory_available_bytes'] >= 1610612736
             and report['resources_before']['free_disk_bytes'] >= 17179869184,
             'SOURCE_PREPARATION_RESOURCE_ADMISSION_ONLY')
        previous = C.parse(C.identity(PREVIOUS / 'preparation/RESULTS.json', 65536,
                                       {'sha256': report['prior_fetch_failure_result_sha256']}, True)[1])
        need(previous['complete'] is False and previous['all_descendants_reaped'] is True,
             'ORIGINAL_SOURCE_FETCH_FAILED_AND_REAPED')
        plan = C.parse(C.identity(PREVIOUS / 'controls/PREPARE_PLAN.original.json', 65536,
                                  {'sha256': PLAN_SHA}, True)[1])
        archive_raw = C.identity(PREVIOUS / 'CI_ORIGINALS.zip', 8388608,
                                  {'bytes': 4896721, 'sha256': ARCHIVE_SHA}, True)[1]
        archive = zipfile.ZipFile(io.BytesIO(archive_raw))
        need(len(archive.namelist()) == len(set(archive.namelist()))
             and archive.testzip() is None, 'ORIGINAL_ARCHIVE_COMPLETE_CRC')
        manifest_raw = archive.read('qualification/PUBLIC_SOURCE_MANIFEST.original.json')
        need(C.sha(manifest_raw) == PUBLIC_MANIFEST_SHA, 'ORIGINAL_C6_FULL_MANIFEST')
        full = C.parse(manifest_raw)
        need(full['source_commit'] == HEAD and full['source_tree'] == TREE
             and full['files'] == 12085, 'FULL_PROVENANCE_MANIFEST_IDENTITY')
        full_rows = {row['path']: row for row in full['tracked_files']}
        blobs = {name[7:]: archive.read(name) for name in archive.namelist() if name.startswith('source/')}
        need(len(blobs) == 749, 'ALL_749_ORIGINAL_EXPORT_SOURCE_MEMBERS')
        for name in SUPPLEMENTS:
            need(name not in blobs, 'SUPPLEMENT_NEVER_REPLACES_ORIGINAL_EXPORT')
            blobs[name] = packet['files'][name]['content'].encode('utf-8')
        need(len(blobs) == 754, 'DECLARED_ORIGINAL_INPUT_SUBSET_SIZE')
        for name, raw in blobs.items():
            wanted = full_rows[name]
            need(C.pin(raw) == {key: wanted[key] for key in ('bytes', 'sha256')}
                 and hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
                 == wanted['git_blob'], 'EVERY_SUBSET_INPUT_MATCHES_FULL_C6_MANIFEST')
        source_files = {name for name in full_rows if name.startswith('src/')}
        need(source_files <= set(blobs) and len(source_files) == 530,
             'NO_ORIGINAL_SRC_FILE_OMITTED')
        targets = {'src/lib.rs', 'src/main.rs', 'src/bin/jobctl.rs'}
        for name in full_rows:
            for prefix in ('tests', 'examples', 'benches'):
                if name.startswith(prefix + '/') and name.endswith('.rs'):
                    tail = name[len(prefix) + 1:]
                    if '/' not in tail or (tail.count('/') == 1 and tail.endswith('/main.rs')):
                        targets.add(name)
        need(targets <= set(blobs) and len(targets) == 19, 'ALL_ORIGINAL_CARGO_TARGET_PATHS_RETAINED')
        need(not any(name in full_rows for name in ('build.rs', '.cargo/config', '.cargo/config.toml')),
             'NO_OMITTED_ROOT_BUILD_OR_CARGO_CONFIGURATION')
        cargo = tomllib.loads(blobs['Cargo.toml'].decode())
        need('workspace' not in cargo and cargo['package'].get('build') is None,
             'ORIGINAL_SINGLE_PACKAGE_WITHOUT_BUILD_SCRIPT')
        includes = macro_inputs(blobs)
        report['literal_include_sites'] = len(includes)
        report['include_scan_scope'] = 'Literal macro input completeness, not a full Rust AST/cfg proof; actual compilation remains required.'
        report['original_Cargo_target_paths'] = sorted(targets)
        original_rows = [full_rows[name] for name in sorted(blobs)]
        report['original_input_subset_manifest'] = C.save(
            OUT, 'ORIGINAL_INPUT_SUBSET.json', C.canonical({
                'schema': 'wsp22-p1-original-c6-input-subset.v1', 'is_full_tree': False,
                'source_commit': HEAD, 'source_tree': TREE,
                'archive_sha256': ARCHIVE_SHA, 'files': original_rows}))
        C.save(OUT, 'PUBLIC_SOURCE_MANIFEST.original.json', manifest_raw)
        for name, raw in blobs.items():
            C.save(SOURCE, name, raw)
            if full_rows[name]['mode'] == '100755':
                (SOURCE / name).chmod(0o700)
        allowed = {row['path']: row for row in plan['prepared_delta']['files']}
        need(len(allowed) == 3, 'EXACT_THREE_PREPARED_SOURCE_DELTAS')
        for name, pin in allowed.items():
            raw = C.identity(PREVIOUS / 'controls/prepared' / name, 65536, pin, True)[1]
            if name in blobs:
                C.identity(SOURCE / name, 65536, full_rows[name])
                (SOURCE / name).unlink()
            C.save(SOURCE, name, raw)
        for name, pin in plan['Rust_tool_pins'].items():
            C.identity(TOOLCHAIN / name, 67108864, pin)
        for name in ('config', 'config.toml'):
            path = Path('/home/alex/.cargo') / name
            need(not path.exists() and not path.is_symlink(), 'NO_GLOBAL_CARGO_CONFIGURATION')
        env = {key: os.environ[key] for key in ('HOME', 'USER', 'LOGNAME', 'LANG', 'LC_ALL')
               if key in os.environ}
        env.update(PATH=str(TOOLCHAIN) + ':/usr/bin:/bin',
                   CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='1', CARGO_INCREMENTAL='0',
                   CARGO_TARGET_DIR=str(ROOT / 'metadata_target'),
                   RUSTC=str(TOOLCHAIN / 'rustc'), CARGO=str(TOOLCHAIN / 'cargo'),
                   RUSTFMT=str(TOOLCHAIN / 'rustfmt'), RUSTUP_TOOLCHAIN='1.95.0',
                   RUSTUP_SKIP_UPDATE_CHECK='1', PYTHONDONTWRITEBYTECODE='1', NO_COLOR='1')
        runner = C.Runner(OUT, cpu, started + 570, env)
        metadata = runner.run('CARGO_METADATA', [str(TOOLCHAIN / 'cargo'), 'metadata',
                              '--no-deps', '--format-version=1', '--locked', '--offline', '--all-features'],
                              SOURCE, 60, 55, 1073741824, True)
        observed = C.parse(C.identity(Path(metadata['stdout']['path']), 1048576,
                                      metadata['stdout'], True)[1])
        need(len(observed['packages']) == 1 and observed['packages'][0]['name'] == 'hepta-runtime',
             'ORIGINAL_ROOT_PACKAGE_ONLY')
        actual_targets = observed['packages'][0]['targets']
        actual_paths = [Path(row['src_path']).relative_to(SOURCE).as_posix() for row in actual_targets]
        need(set(actual_paths) == targets and len(actual_paths) == len(targets),
             'CARGO_ACTUALLY_DISCOVERS_ALL_19_ORIGINAL_TARGETS')
        report['observed_Cargo_targets'] = [
            {'name': row['name'], 'kind': row['kind'], 'src_path': path}
            for row, path in zip(actual_targets, actual_paths)]
        report['source_preparation_wall_seconds'] = time.monotonic() - started
        runner.run('FORMAT_ONLY', [str(TOOLCHAIN / 'cargo'), 'fmt', '--all'],
                   SOURCE, 60, 55, 1073741824, True)
        expected_names = set(blobs) | set(allowed)
        actual_names = set()
        for path in SOURCE.rglob('*'):
            need(not path.is_symlink() and (path.is_file() or path.is_dir()), 'REGULAR_SOURCE_TREE')
            if path.is_file():
                actual_names.add(path.relative_to(SOURCE).as_posix())
        need(actual_names == expected_names and len(actual_names) == 756,
             'EXACT_FORMATTED_SUBSET_MEMBER_SET_NO_TARGET_OUTPUT')
        rows = []
        changes = []
        for name in sorted(expected_names):
            raw = (SOURCE / name).read_bytes()
            pin = C.pin(raw)
            if name not in allowed:
                need(raw == blobs[name], 'FORMAT_CHANGED_UNAPPROVED_SOURCE:' + name)
            else:
                if pin != {key: allowed[name][key] for key in ('bytes', 'sha256')}:
                    changes.append(name)
                C.save(OUT, 'formatted/' + name, raw)
            wanted_exec = full_rows.get(name, {}).get('mode', '100644') == '100755'
            need(bool((SOURCE / name).stat().st_mode & 0o111) == wanted_exec,
                 'ORIGINAL_SOURCE_EXECUTABLE_MODES')
            rows.append({'path': name, **pin})
        report['formatted_source_manifest'] = C.save(
            OUT, 'FORMATTED_SOURCE_MANIFEST.json', C.canonical({'files': rows}))
        report['formatted_overlays'] = [row for row in rows if row['path'] in allowed]
        report['format_changed_paths'] = changes
        report['formatted_source_files'] = len(rows)
        report['formatted_source_bytes'] = sum(row['bytes'] for row in rows)
        report['resources_after'] = {'memory_available_bytes': C.memory_available(),
                                     'free_disk_bytes': shutil.disk_usage(ROOT).free}
        report['status'] = 'SOURCE_SUBSET_AND_FORMAT_PREPARED_ONLY'
        report['complete'] = True
    except BaseException as exc:
        report['errors'].append({'type': type(exc).__name__, 'message': str(exc)[:2000]})
        report['status'] = 'ARCHIVE_PREPARATION_FAILED'
    finally:
        if runner is not None:
            report['all_descendants_reaped'] = runner.finish()
            report['runs'] = runner.rows
            report['adopted_descendants'] = runner.adopted
            report['finish_errors'] = runner.finish_errors
        else:
            adopted, clean = C.reap()
            report['all_descendants_reaped'] = clean
            report['adopted_descendants'] = adopted
            report['finish_errors'] = []
        if not report['all_descendants_reaped'] or report['finish_errors']:
            report['complete'] = False
            report['status'] = 'ARCHIVE_PREPARATION_CLEANUP_FAILED'
        report['wall_seconds'] = time.monotonic() - started
        result = C.save(OUT, 'RESULTS.json', C.canonical(report))
        C.save(OUT, 'COMPLETE.json', C.canonical({
            'schema': report['schema'], 'result': result, 'complete': report['complete'],
            'all_descendants_reaped': report['all_descendants_reaped'],
            'wall_seconds': report['wall_seconds']}))
        signal.alarm(0)
        print(json.dumps({'result': result, 'complete': report['complete'],
                          'status': report['status'],
                          'all_descendants_reaped': report['all_descendants_reaped']}, sort_keys=True), flush=True)
    return 0 if report['complete'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
