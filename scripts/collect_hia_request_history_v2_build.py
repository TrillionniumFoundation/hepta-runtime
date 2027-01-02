#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind one original release build to the new scoped-v2 public acceptance.

The separately declared whole-loop owner includes all source reads, the exact
existing Cargo invocation and evidence collection. Its absolute deadline is
derived from the existing job start; no stage restarts that 150-minute budget.
Raw build and owner streams remain in the private evidence directory.
"""
from pathlib import Path, PurePosixPath
import argparse
import hashlib
import importlib.util
import json
import math
import os
import re
import signal
import stat
import subprocess
import sys
import time
import zipfile

BUILD_ARGV = ['cargo', 'build', '--locked', '--all-features', '--release', '--bins', '--examples']
OWNER_SHA256 = '57f0598d001f07c5492f3447dfc8d4d2fde01254e1dd4f3cfdc7ea1ac9137d9e'
BUDGET_SHA256 = 'f548276d8dcddb49022957c79cef11e9000bab1216157ce7170ba641e0c94ff8'
FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
IMAGE = 'src/mcp/runtime/request_history_page_v2_x86_64.bin'
IMAGE_PIN = {'bytes': 147468, 'sha256': 'eb649dca227e305855ea2073c00ad70c07e0ddca2b533e8df468f252600bbc3e'}
GATE_PINS = {
    'tests/request_history_v2_public_acceptance.py': (34543, 'ee4cf1f950cd012f1c71d3cebc653f0cb1069c2af8b18a142c9376ab984e0dfb'),
    'scripts/run_request_history_v2_public_gate.py': (5750, 'fdc7022e86756e84dcef507077a1bceeaf8000d249ec35e5e1432a5a781c68df'),
    'tests/test_request_history_v2_public_source.py': (14956, '64a5e0473e716c8cb7ef323f1af7d521f75be54f13dcf1bfcb623fae04f24f1a'),
    'tests/fixtures/request_history_v2_public_owner.py': (8296, 'a52e44f79911b7e3f0f855e5224c689857e6e24fe4ebdda2163db1b94471a5ce'),
}
GIT_OVERRIDES = {'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY',
    'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_COMMON_DIR', 'GIT_REPLACE_REF_BASE', 'GIT_CONFIG_COUNT',
    'GIT_CONFIG_PARAMETERS', 'GIT_CONFIG', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM',
    'GIT_CONFIG_NOSYSTEM', 'GIT_NAMESPACE', 'GIT_SHALLOW_FILE',
    'GIT_CEILING_DIRECTORIES', 'GIT_DISCOVERY_ACROSS_FILESYSTEM'}
BUILD_OVERRIDES = {'CARGO_TARGET_DIR', 'CARGO_BUILD_TARGET', 'CARGO_BUILD_RUSTC', 'CARGO_BUILD_RUSTC_WRAPPER',
    'CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER', 'RUSTC', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER',
    'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS'}
PROFILES = {'HEPTA_HIA_REQUEST_HISTORY_PROFILE': 'native-history-v2',
            'HEPTA_HIA_PENDING_VIEW_PROFILE': 'native-pending-v2', 'HEPTA_HIA_USAGE_PROFILE': 'native-usage-v1',
            'HEPTA_HIA_REQUEST_STATUS_PROFILE': 'native-status-v1',
            'HEPTA_HIA_REQUEST_RESULT_PROFILE': 'native-result-v1'}


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def private_write(path, raw):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def save(path, value):
    private_write(path, encoded(value))


def relative(name):
    require(type(name) is str and name and '\0' not in name, 'nonempty canonical relative path required')
    path = PurePosixPath(name)
    require(not path.is_absolute() and '..' not in path.parts and path.as_posix() == name, 'unsafe relative path')
    name.encode('utf-8')
    return path


def native9(value):
    return {key: getattr(value, key) for key in FIELDS}


def read_regular(path):
    require(path.is_absolute() and path.resolve(strict=True) == path, 'canonical regular path required')
    first = path.lstat()
    require(stat.S_ISREG(first.st_mode) and first.st_nlink == 1, 'regular single-link file required')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        require(native9(os.fstat(stream.fileno())) == native9(first), 'opened file identity differs')
        raw = stream.read()
        require(native9(os.fstat(stream.fileno())) == native9(first), 'opened file changed during complete read')
    require(len(raw) == first.st_size and native9(path.lstat()) == native9(first), 'file changed during complete read')
    return raw, {**pin(raw), 'mode': format(stat.S_IMODE(first.st_mode), '04o'), 'native9': native9(first)}


def load_fixed(path, sha, name):
    raw, _ = read_regular(path)
    require(re.fullmatch('[0-9a-f]{64}', sha) and hashlib.sha256(raw).hexdigest() == sha, 'fixed support source differs')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


def validate_budget(root, ledger_path, expected_head):
    module = load_fixed(root / 'scripts/hia_request_history_v2_job_budget.py', BUDGET_SHA256, 'fixed_job_budget')
    raw, _ = read_regular(ledger_path)
    ledger = decode(raw)
    require(ledger['schema'] == 'runtime.request-history-v2.original-job-budget.v1', 'budget schema differs')
    require(ledger['repository'] == module.REPOSITORY == os.environ['GITHUB_REPOSITORY'], 'repository differs')
    require(ledger['original_job_seconds'] == 9000 and ledger['cleanup_seconds'] == 3, 'original job budget differs')
    require(ledger['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip(), 'budget boot differs')
    require(ledger['run_id'] == int(os.environ['GITHUB_RUN_ID']) and ledger['attempt'] == int(os.environ['GITHUB_RUN_ATTEMPT'])
            and ledger['runner_name'] == os.environ['RUNNER_NAME'] and ledger['event_head'] == expected_head,
            'budget current run/runner/head differs')
    official, _ = read_regular(ledger_path.parent / 'official-jobs.json')
    require(pin(official) == ledger['official_jobs'], 'complete original public job metadata differs')
    job, started = module.select_job(decode(official), run_id=ledger['run_id'], attempt=ledger['attempt'],
        runner_name=ledger['runner_name'], event_head=expected_head)
    require(job['id'] == ledger['job_id'] and job['runner_id'] == ledger['runner_id']
            and job['started_at'] == ledger['job_started_at'], 'actual metadata identity differs')
    url = (f'https://api.github.com/repos/{module.REPOSITORY}/actions/runs/{ledger["run_id"]}'
           f'/attempts/{ledger["attempt"]}/jobs?per_page=100&page=1')
    require(ledger['official_url'] == url, 'official metadata endpoint differs')
    clock = module.deadline_from_http(job_started=started, date_header=ledger['http_date'],
        age_header=ledger['http_age'], request_started=ledger['request_started_monotonic'],
        request_finished=ledger['request_finished_monotonic'])
    require(all(ledger[key] == value for key, value in clock.items()), 'fixed deadline derivation differs')
    now = time.monotonic()
    require(clock['request_finished_monotonic'] <= now < clock['job_deadline_monotonic'] - 3,
            'the original job has no remaining complete owned interval')
    terminal, _ = read_regular(ledger_path.parent / 'TERMINAL.json')
    report = decode(terminal)
    require(report['passed'] is True and report['budget'] == pin(raw) and report['product_calls'] == 0,
            'original budget-capture receipt differs')
    return ledger


def validate_host(root):
    require(sys.platform == 'linux' and root == Path(os.environ['GITHUB_WORKSPACE']).resolve(strict=True),
            'actual Linux source checkout required')
    require(os.environ.get('GITHUB_JOB') == 'pending-native' and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'
            and os.environ.get('RUNNER_OS') == 'Linux' and os.environ.get('RUNNER_ARCH') == 'X64', 'existing hosted lane required')
    require(not GIT_OVERRIDES.intersection(os.environ) and not BUILD_OVERRIDES.intersection(os.environ),
            'inherited object/index/target/compiler override refused')
    require(not any(key.startswith('CARGO_PROFILE_RELEASE_') or key.startswith('CARGO_TARGET_') for key in os.environ),
            'inherited release/target override refused')
    require(all(os.environ.get(key) == value for key, value in PROFILES.items()), 'actual reviewed build profile differs')
    require(os.environ.get('CARGO_INCREMENTAL') == '0' and os.environ.get('CARGO_BUILD_JOBS') == '1', 'original build resources differ')


def remaining(deadline):
    value = deadline - time.monotonic()
    require(math.isfinite(value) and value > 0, 'fixed whole-loop deadline expired')
    return value


def command(root, private, commands, name, argv, deadline, *, per_command=None):
    seconds = remaining(deadline)
    if per_command is not None:
        seconds = min(seconds, per_command)
    started = time.monotonic()
    record = {'name': name, 'argv': argv, 'cwd': str(root), 'started_monotonic': started,
              'whole_loop_deadline_monotonic': deadline, 'command_timeout_seconds': seconds, 'passed': False}
    save(private / (name + '.started.json'), record)
    paths = {suffix: private / (name + '.' + suffix) for suffix in ('stdout', 'stderr')}
    descriptors = {key: os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600) for key, path in paths.items()}
    try:
        with os.fdopen(descriptors['stdout'], 'wb') as stdout, os.fdopen(descriptors['stderr'], 'wb') as stderr:
            seconds = min(seconds, remaining(deadline))
            record['launch_monotonic'] = time.monotonic()
            record['command_timeout_seconds'] = seconds
            result = subprocess.run(argv, cwd=root, env=dict(os.environ), stdin=subprocess.DEVNULL,
                                    stdout=stdout, stderr=stderr, timeout=seconds, check=False)
            record['returncode'] = result.returncode
            stdout.flush(); stderr.flush(); os.fsync(stdout.fileno()); os.fsync(stderr.fileno())
        record['finished_monotonic'] = time.monotonic()
        record['passed'] = result.returncode == 0 and record['finished_monotonic'] < deadline
    except BaseException as error:
        record['error'] = {'type': type(error).__name__, 'message': str(error)}
        raise
    finally:
        record['elapsed_seconds'] = time.monotonic() - started
        for key, path in paths.items():
            if path.is_file():
                record[key] = pin(read_regular(path)[0])
        save(private / (name + '.json'), record)
        commands.append(record)
    require(record['passed'], 'actual original command failed or exceeded the remaining budget: ' + name)
    return read_regular(paths['stdout'])[0]


def git(root, private, commands, name, args, deadline):
    return command(root, private, commands, name, ['git', '-c', 'protocol.allow=never',
        '-c', 'core.fsmonitor=false', '--no-replace-objects', '-C', str(root), *args], deadline, per_command=30)


def parse_tree(raw):
    require(raw.endswith(b'\0'), 'complete NUL-delimited Git tree required')
    result = {}
    for entry in raw[:-1].split(b'\0'):
        prefix, name = entry.split(b'\t', 1)
        mode, kind, oid = prefix.split(b' ')
        path = name.decode('utf-8')
        relative(path)
        require(kind == b'blob' and mode in (b'100644', b'100755') and re.fullmatch(b'[0-9a-f]{40}', oid),
                'ordinary complete regular Git source required')
        require(path not in result, 'duplicate Git source path')
        result[path] = {'git_mode': mode.decode(), 'git_blob': oid.decode()}
    return result


def capture_source(root, entries, deadline):
    found = set()
    for directory, dirs, names in os.walk(root, followlinks=False):
        parent = Path(directory)
        if parent == root:
            dirs[:] = [name for name in dirs if name not in ('.git', 'target')]
        for name in dirs:
            require(not (parent / name).is_symlink(), 'source directory symlink refused')
        for name in names:
            if parent == root and name == '.git':
                continue
            found.add((parent / name).relative_to(root).as_posix())
    require(found == set(entries), 'complete source path set differs from actual commit')
    rows = {}
    for name, expected in entries.items():
        remaining(deadline)
        raw, row = read_regular(root / name)
        oid = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
        mode = '100755' if row['mode'] == '0755' else '100644' if row['mode'] == '0644' else None
        require(mode == expected['git_mode'] and oid == expected['git_blob'], 'actual complete source differs: ' + name)
        rows[name] = {**row, **expected}
    remaining(deadline)
    return rows


def source_fingerprint(rows):
    names = ['Cargo.toml', 'Cargo.lock'] + sorted(name for name in rows if name.startswith('src/')
        and PurePosixPath(name).suffix in ('.rs', '.py'))
    values = {name: {key: rows[name][key] for key in ('bytes', 'sha256')} for name in names}
    return hashlib.sha256(json.dumps(values, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def select_build_script(root, private, deadline):
    paths = sorted((root / 'target/release/build').glob('hepta-runtime-*/output'))
    require(len(paths) == 1, 'one original release build-script output required; do not infer from an ambiguous cache')
    remaining(deadline)
    raw, row = read_regular(paths[0].absolute())
    lines = raw.decode('utf-8').splitlines()
    require('cargo:rustc-cfg=hia_request_history_native' in lines and
            'cargo:rustc-cfg=hia_request_history_native_v2' in lines, 'actual v2 build selection output missing')
    require('cargo:rustc-cfg=hia_request_history_native_v1' not in lines, 'mixed v1/v2 build selection')
    require(all(lines.count(line) == 1 for line in (
        'cargo:rustc-cfg=hia_request_status_native', 'cargo:rustc-cfg=hia_request_result_native')),
        'actual status/result build selection output missing or repeated')
    private_write(private / 'actual-build-script.stdout', raw)
    return {'source_path': str(paths[0]), 'record': row, 'retained': 'private-originals/actual-build-script.stdout'}


def cargo_binary_bytes(root):
    """Only the fixed original Cargo executable may have Cargo's own hardlinks."""
    path = root / 'target/release/hepta-runtime'
    require(path.resolve(strict=True) == path, 'canonical fixed Cargo executable required')
    first = path.lstat()
    require(stat.S_ISREG(first.st_mode) and stat.S_IMODE(first.st_mode) == 0o755 and first.st_nlink >= 1,
            'original Cargo executable type/mode differs')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        require(native9(os.fstat(stream.fileno())) == native9(first), 'opened Cargo identity differs')
        raw = stream.read()
        require(native9(os.fstat(stream.fileno())) == native9(first), 'Cargo output changed during full read')
    require(native9(path.lstat()) == native9(first) and len(raw) == first.st_size, 'Cargo path changed during full read')
    return raw, {**pin(raw), 'mode': '0755', 'native9': native9(first)}


def retain_binary(root, out):
    raw, original = cargo_binary_bytes(root)
    copied = out / 'bin/hepta-runtime'
    private_write(copied, raw)
    copied.chmod(0o755)
    copy_raw, copy_record = read_regular(copied)
    again, original_after = cargo_binary_bytes(root)
    require(copy_raw == raw == again and original == original_after, 'Cargo executable changed during independent copy')
    require((original['native9']['st_dev'], original['native9']['st_ino']) !=
            (copy_record['native9']['st_dev'], copy_record['native9']['st_ino']), 'private executable must have an independent inode')
    return copied, raw, copy_record, original


def child_main(request_path, expected_pin):
    raw, _ = read_regular(request_path)
    require(pin(raw)['sha256'] == expected_pin, 'whole-loop child request differs')
    request = decode(raw)
    root, out = Path(request['source_root']), Path(request['out'])
    private = out / 'private-originals'
    require(request_path == private / 'REQUEST.json' and request['parent_pid'] == os.getppid(), 'exact current owner parent required')
    require(request['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip(), 'child boot differs')
    deadline = request['deadline_monotonic']
    validate_host(root)
    ledger = validate_budget(root, Path(request['budget_path']), request['expected_head'])
    require(deadline == ledger['job_deadline_monotonic'] - 3, 'whole-loop deadline was restarted or enlarged')
    report = {'schema': 'runtime.request-history-v2.actual-release-build-child.v1', 'passed': False,
              'commands': [], 'build_argv': BUILD_ARGV, 'selector': 'native-history-v2',
              'target': 'x86_64-unknown-linux-gnu', 'product_binary_executed': False,
              'whole_loop_deadline_monotonic': deadline}
    before = entries = None
    try:
        commands = report['commands']
        head = git(root, private, commands, 'source-head', ['rev-parse', 'HEAD'], deadline).strip().decode()
        require(head == request['expected_source'], 'fixed actual source commit differs')
        source_tree = git(root, private, commands, 'source-tree', ['rev-parse', 'HEAD^{tree}'], deadline).strip().decode()
        raw_commit = git(root, private, commands, 'source-raw-commit', ['cat-file', 'commit', 'HEAD'], deadline)
        require(hashlib.sha1(b'commit ' + str(len(raw_commit)).encode() + b'\0' + raw_commit).hexdigest() == head and
                raw_commit.splitlines()[0] == ('tree ' + source_tree).encode(), 'complete actual source commit differs')
        require(not git(root, private, commands, 'source-replaces', ['for-each-ref', '--format=%(refname)', 'refs/replace/'], deadline), 'replace refs refused')
        require(not git(root, private, commands, 'source-clean', ['status', '--porcelain=v1', '--untracked-files=all'], deadline), 'clean committed source required')
        entries = parse_tree(git(root, private, commands, 'source-files', ['ls-tree', '-rz', 'HEAD'], deadline))
        before = capture_source(root, entries, deadline)
        save(private / 'SOURCE_BEFORE.json', before)
        require(not (root / 'target/release').exists(), 'this original release build requires a fresh release directory')
        for name, (length, sha) in GATE_PINS.items():
            require(before[name]['bytes'] == length and before[name]['sha256'] == sha, 'reviewed H79 gate input differs')
        require({key: before[IMAGE][key] for key in ('bytes', 'sha256')} == IMAGE_PIN, 'actual scoped-v2 image differs')
        rustc = command(root, private, commands, 'rustc-version', ['rustc', '--version', '--verbose'], deadline, per_command=30).decode()
        require('release: 1.95.0\n' in rustc and 'host: x86_64-unknown-linux-gnu\n' in rustc, 'original pinned Rust host differs')
        cargo = command(root, private, commands, 'cargo-version', ['cargo', '--version'], deadline, per_command=30).decode()
        require(cargo.startswith('cargo 1.95.0 '), 'original Cargo version differs')
        command(root, private, commands, 'original-release-build', BUILD_ARGV, deadline)
        selection = select_build_script(root, private, deadline)
        binary_path, binary, binary_record, binary_original = retain_binary(root, out)
        require(os.access(binary_path, os.X_OK) and binary[:4] == b'\x7fELF' and binary[4:6] == b'\x02\x01'
                and int.from_bytes(binary[18:20], 'little') == 62, 'actual Linux x86-64 release executable required')
        image, _ = read_regular(root / IMAGE)
        require(pin(image) == IMAGE_PIN and image in binary, 'complete actual v2 image is absent from executable')
        report.update(source_commit=head, source_tree=source_tree, source_fingerprint=source_fingerprint(before),
                      source_file_count=len(before), binary_path=str(binary_path), binary=binary_record,
                      cargo_original_path=str(root / 'target/release/hepta-runtime'), cargo_original=binary_original,
                      actual_build_selection=selection, build_finished_monotonic=time.monotonic())
    except BaseException as error:
        report['error'] = {'type': type(error).__name__, 'message': str(error)}
    finally:
        if entries is not None and before is not None:
            try:
                after = capture_source(root, entries, deadline)
                save(private / 'SOURCE_AFTER.json', after)
                require(after == before, 'complete source bytes/modes/native9 changed during build')
                if 'binary' in report:
                    copy_bytes, copy_record = read_regular(Path(report['binary_path']))
                    origin_bytes, origin_record = cargo_binary_bytes(root)
                    require(copy_record == report['binary'] and origin_record == report['cargo_original']
                            and copy_bytes == origin_bytes, 'actual binary/copy changed before final source check')
                report['all_source_bytes_modes_native9_unchanged'] = True
            except BaseException as error:
                report['after_capture_error'] = {'type': type(error).__name__, 'message': str(error)}
        report['finished_monotonic'] = time.monotonic()
        report['passed'] = ('error' not in report and 'after_capture_error' not in report and
                            report.get('all_source_bytes_modes_native9_unchanged') is True and
                            report['finished_monotonic'] < deadline)
        save(private / 'BUILD_CHILD.json', report)
    if report['passed']:
        remaining(deadline)
        evidence_names = ['private-originals/BUILD_CHILD.json', 'private-originals/actual-build-script.stdout',
            'private-originals/SOURCE_BEFORE.json', 'private-originals/SOURCE_AFTER.json',
            'private-originals/original-release-build.json', 'private-originals/original-release-build.started.json']
        draft = {'schema': 'runtime.request-history-v2.public-build-binding.v1',
            'source_commit': report['source_commit'], 'source_tree': report['source_tree'],
            'source_fingerprint': report['source_fingerprint'], 'selector': 'native-history-v2',
            'target': 'x86_64-unknown-linux-gnu', 'build_passed': True, 'native_qualification_transferred': False,
            'binary': {key: report['binary'][key] for key in ('bytes', 'sha256')},
            'source_inputs': {name: {key: row[key] for key in ('bytes', 'mode', 'sha256')} for name, row in after.items()},
            'gate_inputs': {name: {key: after[name][key] for key in ('bytes', 'mode', 'sha256')} for name in GATE_PINS},
            'build_evidence': {name: pin(read_regular(out / name)[0]) for name in evidence_names},
            'build_script_output': 'private-originals/actual-build-script.stdout',
            'build_owner_receipt': 'private-originals/whole-build.json'}
        save(private / 'BUILD_BINDING_DRAFT.json', draft)
        remaining(deadline)
    print(json.dumps({'passed': report['passed'], 'source_commit': report.get('source_commit'), 'product_binary_executed': False}))
    return 0 if report['passed'] else 1


def replay_release_streams(private, deadline):
    """Replay only the original Cargo command's full streams to its CI channels."""
    report = {'passed': True, 'job_deadline_monotonic': deadline, 'streams': {},
              'request_environment_owner_or_public_gate_streams_replayed': False}
    for suffix, fd in (('stdout', 1), ('stderr', 2)):
        path = private / ('original-release-build.' + suffix)
        row = {'fd': fd, 'source_name': path.name, 'present': False, 'bytes_written': 0}
        report['streams'][suffix] = row
        try:
            remaining(deadline)
            if not path.exists() and not path.is_symlink():
                row['complete'] = True
                continue
            row['present'] = True
            raw, record = read_regular(path)
            row['original'] = record
            while row['bytes_written'] < len(raw):
                remaining(deadline)
                try:
                    written = os.write(fd, memoryview(raw)[row['bytes_written']:])
                except InterruptedError:
                    continue
                require(type(written) is int and 0 < written <= len(raw) - row['bytes_written'],
                        'original CI stream write made invalid progress')
                row['bytes_written'] += written
            remaining(deadline)
            row['complete'] = True
        except BaseException as error:
            row['complete'] = False
            row['error'] = {'type': type(error).__name__, 'message': str(error)}
            report['passed'] = False
    report['finished_monotonic'] = time.monotonic()
    report['passed'] = bool(report['passed'] and report['finished_monotonic'] < deadline)
    return report


def make_binding(root, out, owner_result, child, deadline):
    require(owner_result['passed'] is True and owner_result['echild'] is True and owner_result['returncode'] == 0
            and owner_result['complete_within_job_deadline'] is True and child['passed'] is True, 'whole-loop build has not passed')
    remaining(deadline)
    private = out / 'private-originals'
    binding = decode(read_regular(private / 'BUILD_BINDING_DRAFT.json')[0])
    require(binding['source_commit'] == child['source_commit'] and binding['source_tree'] == child['source_tree']
            and binding['source_fingerprint'] == child['source_fingerprint']
            and len(binding['source_inputs']) == child['source_file_count']
            and binding['binary'] == {key: child['binary'][key] for key in ('bytes', 'sha256')}, 'whole-loop binding draft differs')
    # The only post-owner addition is the owner's now-terminal receipt. Full
    # source, binary and build-output reads were already inside the owned child.
    for name in ('whole-build.json', 'whole-build.started.json'):
        raw, _ = read_regular(private / name)
        if name == 'whole-build.json':
            require(decode(raw) == owner_result, 'actual terminal owner receipt differs')
        binding['build_evidence']['private-originals/' + name] = pin(raw)
    remaining(deadline)
    save(out / 'BUILD_BINDING.json', binding)
    return pin(read_regular(out / 'BUILD_BINDING.json')[0])


def paths(args):
    root = args.source_root.resolve(strict=True)
    require(root == args.source_root.absolute(), 'canonical source-root argument required')
    temporary = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    out = args.out.absolute()
    require(out == temporary / 'runtime-history-v2-release-build' and out.resolve() == out, 'fixed independent evidence path required')
    require(args.budget.absolute() == temporary / 'runtime-history-v2-job-budget/BUDGET.json', 'fixed original budget input required')
    require(not out.is_relative_to(root), 'build evidence must be outside source checkout')
    require(re.fullmatch('[0-9a-f]{40}', args.expected_source) and re.fullmatch('[0-9a-f]{40}', args.expected_head), 'actual commit inputs required')
    return root, out


def build(args):
    root, out = paths(args)
    require(not out.exists(), 'one fresh build attempt only; never replay an unknown output')
    validate_host(root)
    ledger = validate_budget(root, args.budget.absolute(), args.expected_head)
    out.mkdir(mode=0o700)
    private = out / 'private-originals'
    private.mkdir(mode=0o700)
    owner = load_fixed(root / 'scripts/hia_request_history_v2_build_owner.py', OWNER_SHA256, 'new_complete_build_owner')
    deadline = ledger['job_deadline_monotonic'] - 3
    request = {'source_root': str(root), 'out': str(out), 'expected_source': args.expected_source,
               'expected_head': args.expected_head, 'budget_path': str(args.budget.absolute()),
               'parent_pid': os.getpid(), 'boot_id': ledger['boot_id'], 'deadline_monotonic': deadline}
    request_path = private / 'REQUEST.json'
    save(request_path, request)
    request_sha = pin(read_regular(request_path)[0])['sha256']
    argv = [sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--owned-child', str(request_path), request_sha]
    terminal = {'schema': 'runtime.request-history-v2.actual-release-build-terminal.v1', 'passed': False,
                'source_commit': args.expected_source, 'original_build_argv': BUILD_ARGV,
                'original_job_deadline_monotonic': ledger['job_deadline_monotonic'],
                'whole_loop_deadline_monotonic': deadline, 'product_binary_executed': False,
                'native_qualification_awarded': False, 'private_originals_exported': False}
    try:
        result = owner.run(private, 'whole-build', argv, deadline,
            job_deadline_monotonic=ledger['job_deadline_monotonic'], cwd=root, env=dict(os.environ))
        terminal['owner'] = result
        for suffix in ('stdout', 'stderr'):
            (private / ('whole-build.' + suffix)).chmod(0o600)
        require(result['passed'], 'new whole-loop owner refused the original release build')
        previous = signal.getsignal(signal.SIGALRM)
        def expired(signum, frame):
            raise TimeoutError('original job deadline expired during receipt sealing')
        signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, remaining(ledger['job_deadline_monotonic']))
        try:
            child = decode(read_regular(private / 'BUILD_CHILD.json')[0])
            terminal['build_binding'] = make_binding(root, out, result, child, ledger['job_deadline_monotonic'])
            terminal['binary_path'] = child['binary_path']
            terminal['passed'] = time.monotonic() < ledger['job_deadline_monotonic']
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
    except BaseException as error:
        terminal['error'] = {'type': type(error).__name__, 'message': str(error)}
    finally:
        previous = signal.getsignal(signal.SIGALRM)
        def replay_expired(signum, frame):
            raise TimeoutError('original job deadline expired during original Cargo log replay')
        try:
            signal.signal(signal.SIGALRM, replay_expired)
            signal.setitimer(signal.ITIMER_REAL, remaining(ledger['job_deadline_monotonic']))
            terminal['ci_build_log_replay'] = replay_release_streams(private, ledger['job_deadline_monotonic'])
            require(terminal['ci_build_log_replay']['passed'], 'complete original Cargo CI log replay failed')
        except BaseException as error:
            terminal['passed'] = False
            terminal['ci_build_log_replay_error'] = {'type': type(error).__name__, 'message': str(error)}
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
    save(out / 'TERMINAL.json', terminal)
    print(json.dumps({'passed': terminal['passed'], 'build_binding': terminal.get('build_binding'), 'product_binary_executed': False}))
    return 0 if terminal['passed'] else 1


def public(args):
    root, out = paths(args)
    validate_host(root)
    ledger = validate_budget(root, args.budget.absolute(), args.expected_head)
    require(remaining(ledger['job_deadline_monotonic']) > 183, 'full original 180/+3 public owner will not fit; do not shrink or restart it')
    terminal = decode(read_regular(out / 'TERMINAL.json')[0])
    require(terminal['passed'] is True and terminal['source_commit'] == args.expected_source, 'actual current release build required')
    binding = out / 'BUILD_BINDING.json'
    require(pin(read_regular(binding)[0]) == terminal['build_binding'], 'actual complete binding differs')
    wrapper = root / 'scripts/run_request_history_v2_public_gate.py'
    require(pin(read_regular(wrapper)[0]) == dict(zip(('bytes', 'sha256'), GATE_PINS[wrapper.relative_to(root).as_posix()])), 'reviewed public wrapper differs')
    require(terminal['binary_path'] == str(out / 'bin/hepta-runtime'), 'fixed actual independent Cargo copy required')
    argv = [sys.executable, '-I', '-B', str(wrapper), '--binary', terminal['binary_path'],
            '--source-root', str(root), '--build-binding', str(binding),
            '--expected-build-binding-sha256', terminal['build_binding']['sha256'], '--out', str(out / 'public-gate')]
    result = subprocess.run(argv, cwd=root, check=False)
    require(time.monotonic() <= ledger['job_deadline_monotonic'], 'original job deadline expired during public acceptance')
    return result.returncode


def export(args):
    root, out = paths(args)
    require(out.is_dir() and not out.is_symlink(), 'current evidence directory required')
    # Exact allowlist: no raw build/owner streams or private request/env data.
    names = ['TERMINAL.json', 'BUILD_BINDING.json', 'private-originals/whole-build.json',
             'private-originals/whole-build.started.json', 'private-originals/whole-build.progress.json',
             'private-originals/BUILD_CHILD.json', 'private-originals/SOURCE_BEFORE.json',
             'private-originals/SOURCE_AFTER.json', 'private-originals/actual-build-script.stdout',
             'private-originals/original-release-build.json', 'private-originals/original-release-build.started.json']
    files, errors = {}, []
    for name in names:
        path = out / name
        try:
            if path.exists() or path.is_symlink():
                files['build/' + name.removeprefix('private-originals/')] = read_regular(path)[0]
        except (OSError, ValueError) as error:
            errors.append({'path': name, 'error': type(error).__name__ + ': ' + str(error)})
    public_zip = out / 'public-gate/PUBLIC_EVIDENCE.zip'
    try:
        if public_zip.exists() or public_zip.is_symlink():
            files['public-gate/PUBLIC_EVIDENCE.zip'] = read_regular(public_zip)[0]
    except (OSError, ValueError) as error:
        errors.append({'path': 'public-gate/PUBLIC_EVIDENCE.zip', 'error': type(error).__name__ + ': ' + str(error)})
    stream_pins = {}
    for name in ('whole-build', 'original-release-build'):
        for suffix in ('stdout', 'stderr'):
            path = out / 'private-originals' / (name + '.' + suffix)
            try:
                if path.exists() or path.is_symlink():
                    stream_pins[path.name] = pin(read_regular(path)[0])
            except (OSError, ValueError) as error:
                errors.append({'path': str(path.relative_to(out)), 'error': type(error).__name__ + ': ' + str(error)})
    files['RESTRICTED_ORIGINAL_STREAM_PINS.json'] = encoded({'raw_streams_exported': False,
        'private_request_exported': False, 'streams': stream_pins})
    files['EXPORT_STATUS.json'] = encoded({'selected_metadata_only': True, 'capture_errors': errors,
        'build_terminal_present': 'build/TERMINAL.json' in files,
        'public_gate_export_present': 'public-gate/PUBLIC_EVIDENCE.zip' in files})
    files['PUBLIC_MANIFEST.json'] = encoded({name: pin(raw) for name, raw in files.items()})
    dest = out / 'PUBLIC_EVIDENCE.zip'
    require(not dest.exists(), 'fresh explicit public export required')
    with zipfile.ZipFile(dest, 'x', zipfile.ZIP_DEFLATED) as archive:
        for name, raw in files.items():
            archive.writestr(name, raw)
    dest.chmod(0o600)
    save(out / 'PUBLIC_EXPORT.json', {**pin(read_regular(dest)[0]), 'members': len(files), 'private_originals_exported': False})
    return 0


def main():
    if len(sys.argv) == 4 and sys.argv[1] == '--owned-child':
        return child_main(Path(sys.argv[2]), sys.argv[3])
    parser = argparse.ArgumentParser()
    parser.add_argument('operation', choices=('build', 'public', 'export'))
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--expected-source', required=True)
    parser.add_argument('--expected-head', required=True)
    parser.add_argument('--budget', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    return {'build': build, 'public': public, 'export': export}[args.operation](args)


if __name__ == '__main__':
    raise SystemExit(main())
