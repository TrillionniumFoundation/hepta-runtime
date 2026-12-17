# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Single-attempt pocket4-j1-memory6GiB-target23-v1 source qualification.

The original 19-gate AI395 CI result is not superseded. This source domain is
an explicit 754-file c6 Cargo-input subset plus two new helpers, never a full
Git checkout. All original src files and all Cargo targets remain present. This owner reuses the
unchanged bounded Runner and adds an observed cgroup cap and a live-memory
refusal. It never changes a Cargo profile, retries a failed command, runs a
model, writes a service, or substitutes an old executable.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import time
import zipfile

ROOT = Path('/home/alex/wsp22-p1-archive-target23-ef7f2d66edc9-v1')
CONTROLS = ROOT / 'controls'
OUT = ROOT / 'qualification_attempt_v1'
PREPARATION = Path('/home/alex/wsp22-p1-archive-source-ef7f2d66edc9-v1/formatted_preparation_v1')
ARCHIVE = Path('/home/alex/wsp22-p1-src-ef7f2d66edc9-v1/CI_ORIGINALS.zip')
ARCHIVE_SHA = '1bc970312b4628101a38cf55a033e071f274b5992fd1c149fedab2a590097b20'
SOURCE_DOMAIN = 'original-c6-Cargo-input-subset-754-plus-two-new-helpers'
SOURCE = PREPARATION.parent / 'source'
TEMP = Path('/home/alex/w22p1')
TOOLCHAIN = Path('/home/alex/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin')
HEAD = 'c6e41dde28bf828823ee10dca7d09a13af836209'
TREE = 'b2f74989afa59b530c616415ab2c0ccdb759f019'
PROFILE = 'pocket4-j1-memory6GiB-target23-v1'
GIB = 1024 ** 3
COMMON_SHA = '22804432703727c566367842f26d56897e3da2586568fad2f0e9c6b7ad956074'
BOUNDARY_SHA = '8b93bf30d3ad3c5ce94ad875d41d7e698fa5b2715754632dd05ed4a70fcc4a5a'
PLAN_SHA = '4c2243a92c32424273f6e805b73f363b47031f4c20fd45605381c1730558e2e7'
PUBLIC_MANIFEST_SHA = 'cabbcf5a9160aebac13f24ec824853f2357217a5bb97c876a3254090d7f2fb3c'


def need(ok, label):
    if not ok:
        raise RuntimeError(label)


def load_module(name, path, wanted):
    need(hashlib.sha256(path.read_bytes()).hexdigest() == wanted, 'ORIGINAL_HELPER_PIN')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def kernel_text(path):
    with path.open('rb') as stream:
        raw = stream.read(4097)
    need(len(raw) <= 4096, 'BOUNDED_CGROUP_VALUE')
    return raw.decode('ascii').strip()


def cgroup_snapshot(cgroup):
    memory_max = kernel_text(cgroup / 'memory.max')
    cpu_max = kernel_text(cgroup / 'cpu.max').split()
    need(memory_max == str(6 * GIB), 'ACTUAL_CGROUP_MEMORYMAX_6GIB')
    need(len(cpu_max) == 2 and all(part.isdecimal() for part in cpu_max)
         and int(cpu_max[0]) == int(cpu_max[1]) > 0, 'ACTUAL_CGROUP_CPUQUOTA_100')
    events = {}
    for line in kernel_text(cgroup / 'memory.events').splitlines():
        key, value = line.split()
        need(key not in events and value.isdecimal(), 'CGROUP_EVENT_FIELDS')
        events[key] = int(value)
    return {
        'path': str(cgroup), 'memory_max_bytes': int(memory_max),
        'cpu_quota_and_period_us': [int(x) for x in cpu_max],
        'memory_current_bytes': int(kernel_text(cgroup / 'memory.current')),
        'memory_peak_bytes': int(kernel_text(cgroup / 'memory.peak')),
        'memory_events': events,
    }


def source_guard(C, boundary, expected, original):
    need(not (SOURCE / '.git').exists() and not (SOURCE / '.git').is_symlink(),
         'ARCHIVE_SNAPSHOT_MUST_NOT_MASQUERADE_AS_GIT_CHECKOUT')
    target = SOURCE / 'target'
    if target.exists() or target.is_symlink():
        need(target.is_dir() and not target.is_symlink() and target.resolve() == target,
             'REAL_OWNED_CARGO_TARGET')
    names = set()
    seen = 0
    for base, dirs, files in os.walk(SOURCE, followlinks=False):
        if Path(base) == SOURCE:
            dirs[:] = [name for name in dirs if name != 'target']
        for name in dirs + files:
            path = Path(base) / name
            seen += 1
            need(seen <= 10000 and not path.is_symlink(), 'SOURCE_DIRECTORY_BOUNDARY')
            need(path.is_file() or path.is_dir(), 'SOURCE_REGULAR_DIRECTORY_MEMBER')
        names.update((Path(base) / name).relative_to(SOURCE).as_posix() for name in files)
    need(names == set(expected), 'EXACT_NAMED_SOURCE_INPUT_SUBSET')
    for name, row in expected.items():
        raw, mode = boundary.read_indexed_file(SOURCE, os.fsencode(name))
        need(C.pin(raw) == {key: row[key] for key in ('bytes', 'sha256')},
             'COMPLETE_CANDIDATE_SOURCE_PIN:' + name)
        wanted_exec = original.get(name, {}).get('mode', '100644') == '100755'
        need(bool(mode & 0o111) == wanted_exec, 'SOURCE_EXECUTABLE_MODE')
    return {'files': len(expected), 'bytes': sum(row['bytes'] for row in expected.values()),
            'full_tree_claimed': False, 'is_git_checkout': False}


def parse_inventory(text, required):
    names = []
    for line in text.splitlines():
        if not line:
            continue
        match = re.fullmatch(r'(.+): (test|benchmark)', line)
        if match:
            names.append(match.group(1))
        else:
            need(re.fullmatch(r'\d+ tests?, \d+ benchmarks?', line) is not None,
                 'COMPLETE_LIBTEST_INVENTORY_GRAMMAR')
    need(len(names) == len(set(names)) and len(required) == len(set(required)) == 23,
         'DISTINCT_LIBTEST_AND_REQUIRED_NAMES')
    need(all(names.count(name) == 1 for name in required), 'EACH_EXACT_TARGET_PRESENT_ONCE')
    return {'actual_total_names': len(names), 'required_names': required,
            'required_present_once': 23, 'names': names}


def main():
    need(not sys.flags.optimize, 'OPTIMIZED_PYTHON_REFUSED')
    need(len(sys.argv) == 2 and re.fullmatch('[0-9a-f]{64}', sys.argv[1]), 'EXACT_CONTROL_SEAL_SHA')
    need(Path(__file__).resolve() == CONTROLS / 'archive_target23_owner.py', 'FIXED_OWNER_PATH')
    need(os.geteuid() == 1000 and Path.home() == Path('/home/alex'), 'FIXED_CONFIGURED_HOST_OWNER')
    C = load_module('target23_common', CONTROLS / 'ci_control_common.py', COMMON_SHA)
    boundary = load_module('target23_boundary', CONTROLS / 'source_byte_boundary.py', BOUNDARY_SHA)
    seal = C.parse(C.identity(CONTROLS / 'SEAL.json', 65536,
                             {'sha256': sys.argv[1]}, True)[1])
    need(seal['schema'] == 'wsp22-p1-target23-controls.v1' and seal['profile'] == PROFILE,
         'FROZEN_LOCAL_QUALIFICATION_PROFILE')
    need(re.fullmatch('[0-9a-f]{40}', seal['source_prepublication_commit']) is not None,
         'FORMATTED_SOURCE_AND_OWNER_PREPUBLICATION_ID')
    need(set(seal['files']) == {'archive_target23_owner.py', 'ci_control_common.py',
                               'source_byte_boundary.py', 'PREPARE_PLAN.original.json',
                               'CONFIG.json'}, 'EXACT_CONTROL_SET')
    for name, pin in seal['files'].items():
        C.identity(CONTROLS / name, 65536, pin)
    plan = C.parse(C.identity(CONTROLS / 'PREPARE_PLAN.original.json', 65536,
                             {'sha256': PLAN_SHA}, True)[1])
    cfg = C.parse(C.identity(CONTROLS / 'CONFIG.json', 65536,
                            seal['files']['CONFIG.json'], True)[1])
    need(set(cfg) == {'schema', 'profile', 'source_preparation_result',
                     'formatted_source_manifest', 'formatted_overlays',
                     'original_input_subset_manifest'}, 'EXACT_SOURCE_BINDING_FIELDS')
    need(cfg['schema'] == 'wsp22-p1-target23-source-bindings.v1'
         and cfg['profile'] == PROFILE, 'SOURCE_BINDING_SCHEMA')
    os.umask(0o077)
    OUT.mkdir(mode=0o700, exist_ok=False)
    need(TEMP.parent.resolve(strict=True) == TEMP.parent and len(str(TEMP).encode()) <= 16
         and not TEMP.exists() and not TEMP.is_symlink(), 'NEW_SHORT_OWNED_TMPDIR')
    TEMP.mkdir(mode=0o700)
    cpu = min(os.sched_getaffinity(0))
    C.initialize_owner(cpu, 600, 6600, GIB, 16 * GIB)
    started = time.monotonic()
    runner = None
    cgroup = None
    report = {
        'schema': 'wsp22-p1-target23-qualification.v1', 'profile': PROFILE,
        'status': 'RUNNING', 'complete': False, 'host': 'pocket4',
        'observed_nodename': os.uname().nodename,
        'source_commit': HEAD, 'source_tree': TREE,
        'source_domain': SOURCE_DOMAIN, 'is_full_c6_tree': False, 'is_git_checkout': False,
        'original_input_subset_files': 754, 'candidate_input_files': 756,
        'source_prepublication_commit': seal['source_prepublication_commit'],
        'control_seal_sha256': sys.argv[1],
        'source_bindings': cfg,
        'target_tests_required': 23, 'target_tests_passed': 0,
        'test_retries': 0, 'source_profile_changes': False,
        'copied_target_cache': False, 'old_executable_substitution': False,
        'full_CI_19_gate_pass_claimed': False, 'old_AI395_failure_preserved': True,
        'model_calls': 0, 'live_service_changes': False, 'runs': [], 'errors': [],
        'original_parent_fixture_order': plan['parent_fixture_order'],
        'original_parent_per_fixture_seconds': 45,
        'resource_contract': {
            'CPUQuota_percent': 100, 'CARGO_BUILD_JOBS': '1', 'CARGO_INCREMENTAL': '0',
            'MemoryMax_bytes': 6 * GIB, 'initial_available_memory_bytes': 8 * GIB,
            'per_command_available_memory_bytes': 8 * GIB,
            'live_memory_available_floor_bytes': 2 * GIB,
            'initial_free_disk_bytes': 16 * GIB, 'per_command_free_disk_bytes': 4 * GIB,
            'live_free_disk_bytes': 2 * GIB, 'owner_wall_seconds': 6600,
            'H_outer_wall_seconds': 6720, 'memory_failure_never_relaxes_limit': True,
        },
    }

    def memory_timer(_signal, _frame):
        if time.monotonic() >= started + 6600:
            signal.setitimer(signal.ITIMER_REAL, 0)
            raise TimeoutError('TARGET23_OWNER_WALL')
        if C.memory_available() < 2 * GIB:
            signal.setitimer(signal.ITIMER_REAL, 0)
            raise MemoryError('TARGET23_LIVE_2GIB_AVAILABLE_MEMORY_FLOOR')

    def admission(initial=False):
        row = {'free_disk_bytes': shutil.disk_usage(ROOT).free,
               'available_memory_bytes': C.memory_available()}
        need(row['free_disk_bytes'] >= (16 if initial else 4) * GIB, 'FREE_DISK_ADMISSION')
        need(row['available_memory_bytes'] >= 8 * GIB, 'FRESH_8GIB_MEMORY_ADMISSION')
        return row

    try:
        report['initial_resource_admission'] = admission(True)
        lines = Path('/proc/self/cgroup').read_text().splitlines()
        roots = [line[3:] for line in lines if line.startswith('0::')]
        need(len(roots) == 1 and roots[0].startswith('/')
             and '..' not in Path(roots[0]).parts, 'UNIFIED_CURRENT_JOB_CGROUP')
        cgroup = Path('/sys/fs/cgroup') / roots[0].lstrip('/')
        report['cgroup_before'] = cgroup_snapshot(cgroup)
        preparation = C.parse(C.identity(PREPARATION / 'RESULTS.json', 65536,
                                         cfg['source_preparation_result'], True)[1])
        need(preparation['complete'] is True
             and preparation['status'] == 'SOURCE_SUBSET_AND_FORMAT_PREPARED_ONLY'
             and preparation['schema'] == 'wsp22-p1-archive-source-preparation.v1'
             and preparation['source_domain'] == SOURCE_DOMAIN
             and preparation['is_full_c6_tree'] is False and preparation['is_git_checkout'] is False
             and preparation['all_descendants_reaped'] is True
             and preparation['errors'] == [] and preparation['finish_errors'] == [],
             'ACTUAL_COMPLETE_SOURCE_PREPARATION')
        need(preparation['formatted_overlays'] == cfg['formatted_overlays'],
             'PUBLISHED_FORMATTED_OVERLAY_BINDINGS')
        raw_manifest = C.identity(PREPARATION / 'FORMATTED_SOURCE_MANIFEST.json',
                                  4194304, cfg['formatted_source_manifest'], True)[1]
        expected = C.source_table(C.parse(raw_manifest))
        need(len(expected) == 756, 'NAMED_ORIGINAL_INPUT_SUBSET_PLUS_TWO_HELPERS')
        original_raw = C.identity(PREPARATION / 'PUBLIC_SOURCE_MANIFEST.original.json',
                                  4194304, {'sha256': PUBLIC_MANIFEST_SHA}, True)[1]
        original = {row['path']: row for row in C.parse(original_raw)['tracked_files']}
        need(len(original) == 12085, 'FULL_ORIGINAL_C6_SOURCE_MANIFEST')
        subset_raw = C.identity(PREPARATION / 'ORIGINAL_INPUT_SUBSET.json', 1048576,
                                cfg['original_input_subset_manifest'], True)[1]
        subset_value = C.parse(subset_raw)
        need(subset_value['schema'] == 'wsp22-p1-original-c6-input-subset.v1'
             and subset_value['is_full_tree'] is False
             and subset_value['source_commit'] == HEAD and subset_value['source_tree'] == TREE
             and subset_value['archive_sha256'] == ARCHIVE_SHA, 'EXPLICIT_PARTIAL_SOURCE_DOMAIN')
        subset = {row['path']: row for row in subset_value['files']}
        need(len(subset) == len(subset_value['files']) == 754
             and all(row == original[name] for name, row in subset.items()),
             'EVERY_SUBSET_FILE_MATCHES_FULL_ORIGINAL_PROVENANCE')
        archive_raw = C.identity(ARCHIVE, 8388608, {'bytes': 4896721, 'sha256': ARCHIVE_SHA}, True)[1]
        with zipfile.ZipFile(io.BytesIO(archive_raw)) as archive:
            archived_source_names = {name[7:] for name in archive.namelist() if name.startswith('source/')}
        supplements = {'examples/native_output_probe.rs', 'examples/native_process_driver.rs',
                       'tests/rea_evidence_checkpoint_http.py', 'tests/rea_model_session_http.py', 'README.md'}
        need(len(archived_source_names) == 749 and set(subset) == archived_source_names | supplements
             and {name for name in original if name.startswith('src/')} <= set(subset),
             'NO_ARCHIVED_INPUT_OR_ORIGINAL_SRC_FILE_OMITTED')
        target_paths = {'src/lib.rs', 'src/main.rs', 'src/bin/jobctl.rs'}
        for name in original:
            for prefix in ('src/bin', 'examples', 'tests', 'benches'):
                if name.startswith(prefix + '/') and name.endswith('.rs'):
                    tail = name[len(prefix) + 1:]
                    if '/' not in tail or (tail.count('/') == 1 and tail.endswith('/main.rs')):
                        target_paths.add(name)
        need(target_paths <= set(subset)
             and sorted(target_paths) == preparation['original_Cargo_target_paths'],
             'ALL_ORIGINAL_CARGO_TARGET_PATHS_RETAINED')
        report['original_Cargo_target_paths'] = sorted(target_paths)
        allowed = {row['path'] for row in plan['prepared_delta']['files']}
        need(len(allowed) == 3 and {row['path'] for row in cfg['formatted_overlays']} == allowed
             and len(cfg['formatted_overlays']) == 3 and set(expected) == set(subset) | allowed,
             'ONLY_ORIGINAL_THREE_CANDIDATE_PATHS')
        for name in set(expected) - allowed:
            need({k: expected[name][k] for k in ('bytes', 'sha256')}
                 == {k: original[name][k] for k in ('bytes', 'sha256')},
                 'ALL_OTHER_ORIGINAL_SOURCE_IDENTITIES_UNCHANGED')
        for row in cfg['formatted_overlays']:
            need(expected.get(row['path']) == row, 'FORMATTED_OVERLAY_IN_COMPLETE_MANIFEST')
        for name, pin in plan['Rust_tool_pins'].items():
            C.identity(TOOLCHAIN / name, 67108864, pin)
        for name in ('config', 'config.toml'):
            path = Path('/home/alex/.cargo') / name
            need(not path.exists() and not path.is_symlink(), 'NO_GLOBAL_CARGO_CONFIG')
        need(not (SOURCE / 'target').exists() and not (SOURCE / 'target').is_symlink(),
             'FRESH_TARGET_REQUIRED_NO_OLD_BUILD_CACHE')
        report['source_before'] = source_guard(C, boundary, expected, original)
        report['source_preparation_wall_seconds'] = time.monotonic() - started
        need(report['source_preparation_wall_seconds'] <= 180,
             'SOURCE_PREPARATION_ADMISSION_180_SECONDS')
        env = {k: os.environ[k] for k in ('HOME', 'USER', 'LOGNAME', 'LANG', 'LC_ALL')
               if k in os.environ}
        env.update(PATH=str(TOOLCHAIN) + ':/usr/bin:/bin', CARGO_NET_OFFLINE='true',
                   CARGO_BUILD_JOBS='1', CARGO_INCREMENTAL='0',
                   RUSTC=str(TOOLCHAIN / 'rustc'), CARGO=str(TOOLCHAIN / 'cargo'),
                   RUSTFMT=str(TOOLCHAIN / 'rustfmt'), RUSTUP_TOOLCHAIN='1.95.0',
                   RUSTUP_SKIP_UPDATE_CHECK='1', RUST_BACKTRACE='0',
                   PYTHONDONTWRITEBYTECODE='1', NO_COLOR='1',
                   TMPDIR=str(TEMP), TMP=str(TEMP), TEMP=str(TEMP), RUNNER_TEMP=str(TEMP))
        need(not any(name.startswith('CARGO_PROFILE_') for name in env)
             and not any(name in env for name in ('RUSTFLAGS', 'RUSTDOCFLAGS',
                                                  'CARGO_ENCODED_RUSTFLAGS', 'CARGO_TARGET_DIR')),
             'ORIGINAL_CARGO_PROFILES_AND_FLAGS')
        os.umask(0o022)
        runner = C.Runner(OUT, cpu, started + 6360, env)
        signal.signal(signal.SIGALRM, memory_timer)
        signal.setitimer(signal.ITIMER_REAL, 1.0, 1.0)
        report['source_checks'] = []

        def run(label, argv, wall, cpu_seconds):
            resources = admission()
            before = source_guard(C, boundary, expected, original)
            try:
                return runner.run(label, argv, SOURCE, wall, cpu_seconds, 16 * GIB, True)
            finally:
                after = source_guard(C, boundary, expected, original)
                report['source_checks'].append({'label': label, 'resources': resources,
                                                'before': before, 'after': after})

        for command in plan['fixed_build_commands']:
            argv = list(command['argv'])
            need(argv[0] == 'cargo', 'FIXED_ORIGINAL_CARGO_COMMAND')
            argv[0] = str(TOOLCHAIN / 'cargo')
            run(command['label'], argv, command['wall_seconds'], command['wall_seconds'])
        build = next(row for row in runner.rows if row['label'] == 'BUILD_LIBTEST')
        messages = C.identity(Path(build['stdout']['path']), 33554432, build['stdout'], True)[1]
        executables = []
        for line in messages.splitlines():
            message = C.parse(line)
            if message.get('reason') == 'compiler-artifact' and message.get('executable'):
                target = message['target']
                if (target['kind'] == ['lib'] and target['name'] == 'hepta_runtime'
                        and message['profile'].get('test') is True):
                    executables.append(message['executable'])
        need(len(executables) == len(set(executables)) == 1, 'ONE_ACTUAL_NEW_LIBTEST')
        executable = Path(executables[0])
        need(executable.parent == SOURCE / 'target/debug/deps'
             and executable.name.startswith('hepta_runtime-'), 'OWNED_NEW_LIBTEST_PATH')
        elf_pin = C.identity(executable, 2 * GIB)
        with executable.open('rb') as stream:
            need(stream.read(4) == b'\x7fELF', 'ACTUAL_ELF_NOT_SCRIPT')
        report['new_libtest'] = {'path': str(executable), **elf_pin}
        inventory = run('LIBTEST_INVENTORY', [str(executable), '--list', '--format', 'terse'], 60, 55)
        listing = C.identity(Path(inventory['stdout']['path']), 33554432,
                             inventory['stdout'], True)[1].decode('utf-8')
        required = plan['libtest_inventory']['required_exact_names']
        parsed = parse_inventory(listing, required)
        report['inventory'] = C.save(OUT, 'LIBTEST_INVENTORY_PARSED.json', C.canonical(parsed))
        for ordinal, name in enumerate(required, 1):
            C.identity(executable, 2 * GIB, elf_pin)
            wall = 2030 if ordinal == 23 else 30
            row = run('EXACT_' + str(ordinal).zfill(2),
                      [str(executable), '--exact', name, '--nocapture', '--test-threads=1'],
                      wall, wall)
            stdout = C.identity(Path(row['stdout']['path']), 33554432, row['stdout'], True)[1].decode()
            need(re.search(r'^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; ',
                           stdout, flags=re.MULTILINE) is not None,
                 'EXACTLY_ONE_EXECUTED_NONIGNORED_PASS')
            C.identity(executable, 2 * GIB, elf_pin)
            report['target_tests_passed'] += 1
        need(report['target_tests_passed'] == 23, 'ALL_23_EXACT_TARGETS_PASSED')
        report['source_after'] = source_guard(C, boundary, expected, original)
        report['status'] = 'PASS_TARGET23_ONLY_NOT_FULL_CI'
        report['complete'] = True
    except BaseException as exc:
        report['errors'].append({'type': type(exc).__name__, 'message': str(exc)[:2000]})
        report['status'] = 'TARGET23_FAILED_NO_RETRY'
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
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
        if cgroup is not None:
            try:
                report['cgroup_after'] = cgroup_snapshot(cgroup)
                need(report['cgroup_after']['memory_events'].get('oom_kill', 0)
                     == report['cgroup_before']['memory_events'].get('oom_kill', 0),
                     'NO_CGROUP_OOM_KILL')
            except BaseException as exc:
                report['errors'].append({'type': type(exc).__name__, 'message': str(exc)[:2000]})
                report['complete'] = False
        report['wall_seconds'] = time.monotonic() - started
        report['children_ru_maxrss_KiB'] = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        if not report['all_descendants_reaped'] or report['finish_errors'] or report['errors']:
            report['complete'] = False
            report['status'] = 'TARGET23_FAILED_NO_RETRY'
        result = C.save(OUT, 'RESULTS.json', C.canonical(report))
        C.save(OUT, 'COMPLETE.json', C.canonical({
            'schema': report['schema'], 'profile': PROFILE, 'result': result,
            'complete': report['complete'], 'all_descendants_reaped': report['all_descendants_reaped'],
            'target_tests_passed': report['target_tests_passed'],
            'full_CI_19_gate_pass_claimed': False, 'wall_seconds': report['wall_seconds'],
        }))
        print(json.dumps({'status': report['status'], 'result': result,
                          'complete': report['complete'],
                          'all_descendants_reaped': report['all_descendants_reaped']},
                         sort_keys=True), flush=True)
    return 0 if report['complete'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
