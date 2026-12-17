# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One bounded, isolated public-source fetch and format-only preparation.

This is not the 23-target qualification owner or a full-CI run. The original
bounded Runner, Git-byte checker and no-follow intake are copied byte for byte.
No existing checkout, service, model, test binary or target cache is modified.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import sys
import time
import tomllib

ROOT = Path('/home/alex/wsp22-p1-src-ef7f2d66edc9-v1')
CONTROLS = ROOT / 'controls'
OUT = ROOT / 'preparation'
SOURCE = ROOT / 'source'
TOOLCHAIN = Path('/home/alex/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin')
HEAD = 'c6e41dde28bf828823ee10dca7d09a13af836209'
TREE = 'b2f74989afa59b530c616415ab2c0ccdb759f019'
SOURCE_MANIFEST = '7aa47f195c1e5048de512866f04cc7fb41f68f91020e60d04d328d19a8a67917'
PINS = {
    'ci_control_common.py': '22804432703727c566367842f26d56897e3da2586568fad2f0e9c6b7ad956074',
    'check_checkout.py': '9c2f75f7d8e0616e8d54acbbc7a12132372f6eaab7b0564689ddc37de8549d8b',
    'source_byte_boundary.py': '8b93bf30d3ad3c5ce94ad875d41d7e698fa5b2715754632dd05ed4a70fcc4a5a',
    'PREPARE_PLAN.original.json': '4c2243a92c32424273f6e805b73f363b47031f4c20fd45605381c1730558e2e7',
}


def need(ok, label):
    if not ok:
        raise RuntimeError(label)


def pinned_module(name, path):
    raw = path.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == PINS[path.name], 'ORIGINAL_CONTROL_PIN')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def main():
    need(not sys.flags.optimize, 'OPTIMIZED_PYTHON_REFUSED')
    need(Path(__file__).resolve() == CONTROLS / 'source_prepare.py', 'FIXED_PRIVATE_OWNER_PATH')
    need(os.geteuid() == 1000 and Path.home() == Path('/home/alex'), 'FIXED_CONFIGURED_HOST_OWNER')
    need(ROOT.resolve(strict=True) == ROOT and stat.S_IMODE(ROOT.stat().st_mode) == 0o700,
         'REAL_PRIVATE_PREPARATION_ROOT')
    C = pinned_module('source_prepare_common', CONTROLS / 'ci_control_common.py')
    pinned_module('source_byte_boundary', CONTROLS / 'source_byte_boundary.py')
    check = pinned_module('source_prepare_checkout', CONTROLS / 'check_checkout.py')
    plan_raw = C.identity(CONTROLS / 'PREPARE_PLAN.original.json', 65536,
                          {'sha256': PINS['PREPARE_PLAN.original.json']}, True)[1]
    plan = C.parse(plan_raw)
    need(plan['source_base']['commit'] == HEAD and plan['source_base']['tree'] == TREE,
         'EXACT_PREPARED_CANDIDATE_BASE')
    os.umask(0o077)
    OUT.mkdir(mode=0o700, exist_ok=False)
    cpu = min(os.sched_getaffinity(0))
    C.initialize_owner(cpu, 600, 1140, 1073741824, 4294967296)

    def deadline(_signal, _frame):
        raise TimeoutError('SOURCE_PREPARATION_1140_SECOND_OWNER')

    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(1140)
    started = time.monotonic()
    runner = None
    report = {
        'schema': 'wsp22-p1-isolated-source-format-preparation.v1',
        'status': 'RUNNING', 'complete': False,
        'source_commit': HEAD, 'source_tree': TREE,
        'configured_host': 'pocket4', 'observed_nodename': os.uname().nodename,
        'root': str(ROOT),
        'source_fetch_attempts_maximum': 1, 'format_attempts_maximum': 1,
        'original_controls': PINS, 'test_executions': 0, 'model_calls': 0,
        'compiler_builds': 0, 'old_checkout_written': False,
        'Git_remote_ref_changes': False, 'source_profile_changes': False,
        'full_CI_19_gate_pass_claimed': False,
        'target23_pass_claimed': False, 'errors': [], 'runs': [],
        'source_preparation_is_separate_cost_from_future_target23': True,
        'source_preparation_limits': {
            'CPU_quota_percent': 100, 'H_MemoryMax_bytes': 1073741824,
            'owner_wall_seconds': 1140, 'outer_wall_seconds': 1200,
            'initial_free_disk_bytes': 17179869184,
            'initial_available_memory_bytes': 1610612736,
            'automatic_retry': False,
        },
    }
    try:
        report['resource_before'] = {
            'free_disk_bytes': shutil.disk_usage(ROOT).free,
            'memory_available_bytes': C.memory_available(),
        }
        need(report['resource_before']['free_disk_bytes'] >= 17179869184,
             'PREPARATION_DISK_ADMISSION')
        need(report['resource_before']['memory_available_bytes'] >= 1610612736,
             'PREPARATION_MEMORY_ADMISSION')
        nextest_paths = [
            Path('/home/qq/wsp_f64_ci_tools_20261215_5177_v1/bin/cargo-nextest'),
            Path('/home/alex/wsp_f64_ci_tools_20261215_5177_v1/bin/cargo-nextest'),
            Path('/usr/bin/cargo-nextest'), Path('/bin/cargo-nextest'),
        ]
        report['original_CI_nextest_location_and_host_translation'] = [
            {'path': str(path), 'exists': path.is_file(),
             'pin': C.identity(path, 134217728) if path.is_file() and not path.is_symlink() else None}
            for path in nextest_paths]
        for name, pin in plan['Rust_tool_pins'].items():
            C.identity(TOOLCHAIN / name, 67108864, pin)
        for name in ('config', 'config.toml'):
            path = Path('/home/alex/.cargo') / name
            need(not path.exists() and not path.is_symlink(), 'NO_UNREVIEWED_GLOBAL_CARGO_CONFIG')
        env = {k: os.environ[k] for k in ('HOME', 'USER', 'LOGNAME', 'LANG', 'LC_ALL')
               if k in os.environ}
        env.update(
            PATH=str(TOOLCHAIN) + ':/usr/bin:/bin',
            GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_NOSYSTEM='1',
            GIT_NO_REPLACE_OBJECTS='1', GIT_TERMINAL_PROMPT='0',
            CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='1', CARGO_INCREMENTAL='0',
            RUSTC=str(TOOLCHAIN / 'rustc'), CARGO=str(TOOLCHAIN / 'cargo'),
            RUSTFMT=str(TOOLCHAIN / 'rustfmt'), RUSTUP_TOOLCHAIN='1.95.0',
            RUSTUP_SKIP_UPDATE_CHECK='1', RUST_BACKTRACE='0',
            PYTHONDONTWRITEBYTECODE='1', NO_COLOR='1')
        runner = C.Runner(OUT, cpu, started + 1110, env)
        git = ['/usr/bin/git', '-c', 'core.hooksPath=/dev/null',
               '-c', 'core.autocrlf=false', '-c', 'credential.helper=',
               '-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always']
        runner.run('SOURCE_GIT_INIT', git + ['init', '--template=', str(SOURCE)],
                   ROOT, 30, 25, 1073741824, True)
        runner.run('SOURCE_GIT_ORIGIN', git + ['remote', 'add', 'origin',
                   'https://github.com/TrillionniumFoundation/hepta-runtime.git'],
                   SOURCE, 15, 10, 1073741824, True)
        runner.run('SOURCE_GIT_FETCH', git + ['fetch', '--depth=1', '--no-tags', 'origin', HEAD],
                   SOURCE, 600, 590, 4294967296, True)
        runner.run('SOURCE_GIT_CHECKOUT', git + ['checkout', '--detach', HEAD],
                   SOURCE, 120, 110, 2147483648, True)
        original = check.inspect(SOURCE)
        need(original['manifest_sha256'] == SOURCE_MANIFEST and
             original['files'] == 12085 and original['bytes'] == 268466337,
             'EVERY_ORIGINAL_C6_SOURCE_BYTE_MATCHES_PUBLISHED_MANIFEST')
        report['original_source_manifest'] = C.save(
            OUT, 'PUBLIC_SOURCE_MANIFEST.original.json', C.canonical(original))
        before = {row['path']: row for row in original['tracked_files']}
        allowed = {row['path']: row for row in plan['prepared_delta']['files']}
        need(len(allowed) == 3, 'ONLY_THREE_ORIGINAL_PREPARED_OVERLAYS')
        overlay_rows = []
        for name, pin in allowed.items():
            raw = C.identity(CONTROLS / 'prepared' / name, 65536, pin, True)[1]
            need(hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
                 == pin['git_blob_sha1'], 'PREPARED_GIT_BLOB')
            target = SOURCE / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if name in before:
                C.identity(target, 65536, before[name])
                # This is the exclusively owned new checkout, never the incumbent.
                target.unlink()
            C.save(SOURCE, name, raw)
            overlay_rows.append({'path': name, **C.pin(raw)})
        report['unformatted_overlays'] = overlay_rows
        row = runner.run('FORMAT_ONLY', [str(TOOLCHAIN / 'cargo'), 'fmt', '--all'],
                         SOURCE, 60, 55, 1073741824, True)
        report['format_only_returncode'] = row['returncode']
        expected_names = set(before) | set(allowed)
        actual_names = set()
        count = 0
        for base, dirs, files in os.walk(SOURCE, followlinks=False):
            if Path(base) == SOURCE:
                dirs[:] = [name for name in dirs if name != '.git']
            for name in dirs + files:
                path = Path(base) / name
                count += 1
                need(count <= 30000 and not path.is_symlink(), 'BOUNDED_NO_SYMLINK_SOURCE')
                need(path.is_file() or path.is_dir(), 'NO_SPECIAL_SOURCE_FILE')
            actual_names.update((Path(base) / name).relative_to(SOURCE).as_posix() for name in files)
        need(actual_names == expected_names, 'EXACT_FORMATTED_SOURCE_MEMBER_SET')
        rows = []
        changed = []
        for name in sorted(expected_names):
            raw, mode = sys.modules['source_byte_boundary'].read_indexed_file(
                SOURCE, os.fsencode(name))
            pin = C.pin(raw)
            if name not in allowed:
                need(pin == {k: before[name][k] for k in ('bytes', 'sha256')},
                     'FORMAT_DID_NOT_CHANGE_ANY_UNAPPROVED_SOURCE')
                need(bool(mode & 0o111) == (before[name]['mode'] == '100755'),
                     'UNCHANGED_EXECUTABLE_MODE')
            elif pin != {k: allowed[name][k] for k in ('bytes', 'sha256')}:
                changed.append(name)
            rows.append({'path': name, **pin})
            if name in allowed:
                C.save(OUT, 'formatted/' + name, raw)
        report['formatted_source_manifest'] = C.save(
            OUT, 'FORMATTED_SOURCE_MANIFEST.json', C.canonical({'files': rows}))
        report['format_changed_paths'] = changed
        report['formatted_overlays'] = [row for row in rows if row['path'] in allowed]
        report['formatted_source_files'] = len(rows)
        report['formatted_source_bytes'] = sum(row['bytes'] for row in rows)
        report['formatted_bytes_require_separate_review_and_pin_before_build'] = True
        lock = tomllib.loads((SOURCE / 'Cargo.lock').read_text())
        registry_roots = []
        registry_parent = Path('/home/alex/.cargo/registry/src')
        if registry_parent.is_dir():
            registry_roots = sorted(p for p in registry_parent.iterdir() if p.is_dir())
        need(len(registry_roots) <= 16, 'BOUNDED_REGISTRY_ROOTS')
        missing = []
        registry_packages = [p for p in lock['package']
                             if p.get('source', '').startswith('registry+')]
        for package in registry_packages:
            name = package['name'] + '-' + package['version']
            if not any((base / name / 'Cargo.toml').is_file() for base in registry_roots):
                missing.append(name)
        report['dependency_cache_metadata'] = {
            'registry_packages': len(registry_packages), 'missing': sorted(missing),
            'metadata_only_not_checksum_qualification': True,
            'Cargo_cache_modified': False,
        }
        report['resource_after'] = {
            'free_disk_bytes': shutil.disk_usage(ROOT).free,
            'memory_available_bytes': C.memory_available(),
        }
        report['status'] = 'SOURCE_AND_FORMAT_PREPARED_ONLY'
        report['complete'] = True
    except BaseException as exc:
        report['errors'].append({'type': type(exc).__name__, 'message': str(exc)[:2000]})
        report['status'] = 'PREPARATION_FAILED'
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
        report['wall_seconds'] = time.monotonic() - started
        if not report['all_descendants_reaped'] or report['finish_errors']:
            report['complete'] = False
            report['status'] = 'PREPARATION_CLEANUP_FAILED'
        result = C.save(OUT, 'RESULTS.json', C.canonical(report))
        C.save(OUT, 'COMPLETE.json', C.canonical({
            'schema': report['schema'], 'complete': report['complete'],
            'all_descendants_reaped': report['all_descendants_reaped'],
            'result': result, 'wall_seconds': report['wall_seconds'],
        }))
        signal.alarm(0)
        print(json.dumps({'status': report['status'], 'result': result,
                          'complete': report['complete'],
                          'all_descendants_reaped': report['all_descendants_reaped']},
                         sort_keys=True), flush=True)
    return 0 if report['complete'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
