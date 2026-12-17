# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Continue only the unstarted formatter after correcting target enumeration.

The earlier metadata command succeeded. Its source inputs and raw result stay
unchanged. Its preparation owner refused because its local target enumerator
omitted the already present auto-discovered hepta-effect-ownerctl binary.
This owner reads that original output, checks all targets against the original
full manifest, and performs the first and only format-only invocation.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import sys
import time

ROOT = Path('/home/alex/wsp22-p1-archive-source-ef7f2d66edc9-v1')
OLD = ROOT / 'preparation'
OUT = ROOT / 'formatted_preparation_v1'
SOURCE = ROOT / 'source'
CONTROLS = Path('/home/alex/wsp22-p1-src-ef7f2d66edc9-v1/controls')
TOOLCHAIN = Path('/home/alex/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin')
COMMON_SHA = '22804432703727c566367842f26d56897e3da2586568fad2f0e9c6b7ad956074'
BOUNDARY_SHA = '8b93bf30d3ad3c5ce94ad875d41d7e698fa5b2715754632dd05ed4a70fcc4a5a'
OLD_RESULT_SHA = '7fc2ed6b5c52966f8fca4aa58da89a0190e4fc1524e222b5afcd4821e0e5172f'
METADATA_SHA = '70e6a29665c584b683afc6d60ac8c7d7e76f386d1e7ea27366020809ded4fe17'
SUBSET_SHA = 'e17c5ad8e6e6d68ca3f0a055944c8466a2390a2886f3318a6248b03685b45eeb'
FULL_SHA = 'cabbcf5a9160aebac13f24ec824853f2357217a5bb97c876a3254090d7f2fb3c'
PLAN_SHA = '4c2243a92c32424273f6e805b73f363b47031f4c20fd45605381c1730558e2e7'


def need(ok, label):
    if not ok:
        raise RuntimeError(label)


def load(name, path, digest):
    raw = path.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == digest, 'PINNED_ORIGINAL_HELPER')
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def main():
    need(not sys.flags.optimize, 'OPTIMIZED_PYTHON_REFUSED')
    need(os.geteuid() == 1000 and Path.home() == Path('/home/alex'), 'FIXED_POCKET4_OWNER')
    C = load('format_continue_common', CONTROLS / 'ci_control_common.py', COMMON_SHA)
    boundary = load('format_continue_boundary', CONTROLS / 'source_byte_boundary.py', BOUNDARY_SHA)
    os.umask(0o077)
    OUT.mkdir(mode=0o700, exist_ok=False)
    C.save(OUT, 'archive_format_continue.py', Path(__file__).read_bytes())
    cpu = min(os.sched_getaffinity(0))
    C.initialize_owner(cpu, 120, 180, 1073741824, 4294967296)

    def deadline(_signal, _frame):
        raise TimeoutError('FORMAT_CONTINUATION_180_SECOND_OWNER')

    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(180)
    started = time.monotonic()
    runner = None
    report = {
        'schema': 'wsp22-p1-archive-source-preparation.v1',
        'phase': 'first-formatter-after-original-metadata',
        'status': 'RUNNING', 'complete': False,
        'source_commit': 'c6e41dde28bf828823ee10dca7d09a13af836209',
        'source_tree': 'b2f74989afa59b530c616415ab2c0ccdb759f019',
        'source_domain': 'original-c6-Cargo-input-subset-754-plus-two-new-helpers',
        'is_full_c6_tree': False, 'is_git_checkout': False,
        'original_full_tree_files': 12085, 'original_source_subset_files': 754,
        'formatted_source_files_expected': 756,
        'archive_sha256': '1bc970312b4628101a38cf55a033e071f274b5992fd1c149fedab2a590097b20',
        'prior_fetch_failure_result_sha256': '1786ef6c8f03314b500c751ce51eeadac932df23a562b4a99a7c2a6035dceeb0',
        'prior_enumerator_failure_result_sha256': OLD_RESULT_SHA,
        'prior_metadata_stdout_sha256': METADATA_SHA,
        'correction': 'Enumerate original src/bin automatic targets as well as explicit binaries, examples, tests and benches; no source file, Cargo target or assertion changed.',
        'host': 'pocket4', 'format_attempts_maximum': 1,
        'compiler_builds': 0, 'test_executions': 0, 'model_calls': 0,
        'metadata_reexecuted': False, 'original_Cargo_files_or_profiles_changed': False,
        'Git_ref_changes': False, 'existing_checkout_written': False,
        'target23_pass_claimed': False, 'full_CI_19_gate_pass_claimed': False,
        'errors': [], 'runs': [],
    }
    try:
        report['resources_before'] = {'memory_available_bytes': C.memory_available(),
                                      'free_disk_bytes': shutil.disk_usage(ROOT).free}
        need(report['resources_before']['memory_available_bytes'] >= 1610612736
             and report['resources_before']['free_disk_bytes'] >= 17179869184,
             'FORMAT_PREPARATION_RESOURCES_ONLY')
        old = C.parse(C.identity(OLD / 'RESULTS.json', 65536, {'sha256': OLD_RESULT_SHA}, True)[1])
        need(old['complete'] is False and old['all_descendants_reaped'] is True
             and old['errors'] == [{'message': 'CARGO_ACTUALLY_DISCOVERS_ALL_19_ORIGINAL_TARGETS',
                                    'type': 'RuntimeError'}]
             and len(old['runs']) == 1 and old['runs'][0]['label'] == 'CARGO_METADATA'
             and old['runs'][0]['returncode'] == 0, 'EXACT_PREDECESSOR_NO_FORMAT_WAS_STARTED')
        subset_raw = C.identity(OLD / 'ORIGINAL_INPUT_SUBSET.json', 1048576,
                                {'sha256': SUBSET_SHA}, True)[1]
        subset = C.parse(subset_raw)
        full_raw = C.identity(OLD / 'PUBLIC_SOURCE_MANIFEST.original.json', 4194304,
                              {'sha256': FULL_SHA}, True)[1]
        full = C.parse(full_raw)
        original = {row['path']: row for row in subset['files']}
        allrows = {row['path']: row for row in full['tracked_files']}
        need(len(original) == 754 and all(row == allrows[name] for name, row in original.items()),
             'UNCHANGED_EXACT_ORIGINAL_C6_INPUT_SUBSET')
        plan = C.parse(C.identity(CONTROLS / 'PREPARE_PLAN.original.json', 65536,
                                  {'sha256': PLAN_SHA}, True)[1])
        allowed = {row['path']: row for row in plan['prepared_delta']['files']}
        before = {name: {'path': name, **{key: row[key] for key in ('bytes', 'sha256')}}
                  for name, row in original.items()}
        before.update({name: {'path': name, **{key: row[key] for key in ('bytes', 'sha256')}}
                       for name, row in allowed.items()})
        need(len(before) == 756, 'FIXED_UNFORMATTED_SOURCE_INPUTS')

        def inventory():
            names = set()
            for path in SOURCE.rglob('*'):
                need(not path.is_symlink() and (path.is_file() or path.is_dir()), 'REGULAR_PRIVATE_INPUT_TREE')
                if path.is_file():
                    names.add(path.relative_to(SOURCE).as_posix())
            need(names == set(before), 'NO_OMITTED_OR_EXTRA_SOURCE_MEMBER')
            rows = []
            for name in sorted(before):
                raw, mode = boundary.read_indexed_file(SOURCE, os.fsencode(name))
                need(bool(mode & 0o111) == (allrows.get(name, {}).get('mode') == '100755'),
                     'UNCHANGED_EXECUTABLE_MODE')
                rows.append({'path': name, **C.pin(raw)})
            return rows

        observed_before = inventory()
        need(observed_before == [before[name] for name in sorted(before)],
             'PREDECESSOR_INPUT_BYTES_STILL_UNFORMATTED_AND_EXACT')
        targets = {'src/lib.rs', 'src/main.rs', 'src/bin/jobctl.rs'}
        for name in allrows:
            for prefix in ('src/bin', 'examples', 'tests', 'benches'):
                if name.startswith(prefix + '/') and name.endswith('.rs'):
                    tail = name[len(prefix) + 1:]
                    if '/' not in tail or (tail.count('/') == 1 and tail.endswith('/main.rs')):
                        targets.add(name)
        need(targets <= set(original) and 'src/bin/hepta-effect-ownerctl.rs' in targets,
             'COMPLETE_ORIGINAL_CARGO_TARGET_ENUMERATION')
        metadata_raw = C.identity(OLD / 'logs/CARGO_METADATA.stdout', 1048576,
                                  {'sha256': METADATA_SHA}, True)[1]
        metadata = C.parse(metadata_raw)
        need(len(metadata['packages']) == 1 and metadata['packages'][0]['name'] == 'hepta-runtime',
             'ORIGINAL_SINGLE_PACKAGE')
        actual = metadata['packages'][0]['targets']
        paths = [Path(row['src_path']).relative_to(SOURCE).as_posix() for row in actual]
        need(len(actual) == len({(tuple(row['kind']), row['name']) for row in actual})
             and set(paths) == targets and len(paths) == len(targets),
             'ACTUAL_CARGO_GRAPH_MATCHES_COMPLETE_ORIGINAL_TARGET_SET')
        report['original_Cargo_target_paths'] = sorted(targets)
        report['observed_Cargo_targets'] = [{'name': row['name'], 'kind': row['kind'], 'src_path': path}
                                            for row, path in zip(actual, paths)]
        report['observed_Cargo_target_count'] = len(actual)
        report['original_input_subset_manifest'] = C.save(OUT, 'ORIGINAL_INPUT_SUBSET.json', subset_raw)
        C.save(OUT, 'PUBLIC_SOURCE_MANIFEST.original.json', full_raw)
        C.save(OUT, 'CARGO_METADATA.original.stdout', metadata_raw)
        for name, pin in plan['Rust_tool_pins'].items():
            C.identity(TOOLCHAIN / name, 67108864, pin)
        for name in ('config', 'config.toml'):
            path = Path('/home/alex/.cargo') / name
            need(not path.exists() and not path.is_symlink(), 'NO_GLOBAL_CARGO_CONFIG')
        env = {key: os.environ[key] for key in ('HOME', 'USER', 'LOGNAME', 'LANG', 'LC_ALL')
               if key in os.environ}
        env.update(PATH=str(TOOLCHAIN) + ':/usr/bin:/bin', CARGO_NET_OFFLINE='true',
                   CARGO_BUILD_JOBS='1', CARGO_INCREMENTAL='0',
                   CARGO_TARGET_DIR=str(ROOT / 'metadata_target'),
                   RUSTC=str(TOOLCHAIN / 'rustc'), CARGO=str(TOOLCHAIN / 'cargo'),
                   RUSTFMT=str(TOOLCHAIN / 'rustfmt'), RUSTUP_TOOLCHAIN='1.95.0',
                   RUSTUP_SKIP_UPDATE_CHECK='1', PYTHONDONTWRITEBYTECODE='1', NO_COLOR='1')
        runner = C.Runner(OUT, cpu, started + 150, env)
        runner.run('FORMAT_ONLY', [str(TOOLCHAIN / 'cargo'), 'fmt', '--all'], SOURCE, 60, 55, 1073741824, True)
        rows = inventory()
        for row in rows:
            if row['path'] not in allowed:
                need(row == before[row['path']], 'FORMAT_CHANGED_UNAPPROVED_ORIGINAL_SOURCE')
            else:
                C.save(OUT, 'formatted/' + row['path'], (SOURCE / row['path']).read_bytes())
        report['formatted_source_manifest'] = C.save(OUT, 'FORMATTED_SOURCE_MANIFEST.json', C.canonical({'files': rows}))
        report['formatted_overlays'] = [row for row in rows if row['path'] in allowed]
        report['format_changed_paths'] = [row['path'] for row in rows if row != before[row['path']]]
        report['formatted_source_files'] = len(rows)
        report['formatted_source_bytes'] = sum(row['bytes'] for row in rows)
        report['resources_after'] = {'memory_available_bytes': C.memory_available(),
                                     'free_disk_bytes': shutil.disk_usage(ROOT).free}
        report['status'] = 'SOURCE_SUBSET_AND_FORMAT_PREPARED_ONLY'
        report['complete'] = True
    except BaseException as exc:
        report['status'] = 'FORMAT_CONTINUATION_FAILED'
        report['errors'].append({'type': type(exc).__name__, 'message': str(exc)[:2000]})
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
            report['status'] = 'FORMAT_CONTINUATION_CLEANUP_FAILED'
        report['wall_seconds'] = time.monotonic() - started
        result = C.save(OUT, 'RESULTS.json', C.canonical(report))
        C.save(OUT, 'COMPLETE.json', C.canonical({'schema': report['schema'], 'result': result,
               'complete': report['complete'], 'all_descendants_reaped': report['all_descendants_reaped'],
               'wall_seconds': report['wall_seconds']}))
        signal.alarm(0)
        print(json.dumps({'result': result, 'status': report['status'], 'complete': report['complete'],
                          'all_descendants_reaped': report['all_descendants_reaped']}, sort_keys=True), flush=True)
    return 0 if report['complete'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
