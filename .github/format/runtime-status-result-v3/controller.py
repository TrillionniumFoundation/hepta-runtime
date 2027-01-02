#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""One isolated Rust1.95 formatting attempt; no product build or execution."""
from pathlib import Path, PurePosixPath
import argparse
import difflib
import hashlib
import json
import math
import os
import stat
import sys
import time
import types
import zipfile

PREFIX = '.github/format/runtime-status-result-v3/'
CONTRACT_SHA256 = '31478c5b4d41535933e61f9d130802b92a974a8d7cb914f612321a09456689a4'
BRANCH = 'integration/hia-runtime-status-result-rustfmt-5ff1fe7-h85-v3-schemafix'
FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
GIT_OVERRIDES = {'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY',
    'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_COMMON_DIR', 'GIT_REPLACE_REF_BASE',
    'GIT_CONFIG_COUNT', 'GIT_CONFIG_PARAMETERS', 'GIT_CONFIG', 'GIT_NAMESPACE',
    'GIT_SHALLOW_FILE', 'GIT_CEILING_DIRECTORIES', 'GIT_DISCOVERY_ACROSS_FILESYSTEM'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def unique(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, 'duplicate JSON field')
        result[name] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def native9(value):
    return {name: getattr(value, name) for name in FIELDS}


def relative(name):
    require(type(name) is str and name and '\0' not in name, 'nonempty relative path required')
    path = PurePosixPath(name)
    require(not path.is_absolute() and '..' not in path.parts and path.as_posix() == name,
            'canonical relative path required')
    name.encode('utf-8')
    return path


def regular(path):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, 'regular single-link file required: ' + str(path))
    raw = path.read_bytes()
    require(len(raw) == before.st_size and native9(path.lstat()) == native9(before),
            'input changed during complete read: ' + str(path))
    mode = stat.S_IMODE(before.st_mode)
    require(mode in (0o644, 0o755), 'source mode outside ordinary Git domain')
    return raw, {**pin(raw), 'mode': '100755' if mode == 0o755 else '100644',
                 'git_blob': blob(raw), 'native9': native9(before)}


def save(path, value):
    raw = encode(value)
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def file_pin(path):
    digest = hashlib.sha256()
    length = 0
    with path.open('rb') as stream:
        for raw in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(raw)
            length += len(raw)
    return {'bytes': length, 'sha256': digest.hexdigest()}


def tree(entries):
    folders = {}
    for name, row in entries.items():
        parts = relative(name).parts
        current = folders
        for part in parts[:-1]:
            require(not isinstance(current.get(part), tuple), 'file/directory collision')
            current = current.setdefault(part, {})
        require(parts[-1] not in current, 'duplicate tree member')
        current[parts[-1]] = (row['mode'], row['git_blob'])
    def emit(folder):
        rows = []
        for name, value in folder.items():
            if isinstance(value, dict):
                mode, oid = '40000', emit(value)
                order = name.encode() + b'/'
            else:
                mode, oid = value
                order = name.encode()
            require(mode in ('100644', '100755', '40000'), 'unexpected Git mode')
            rows.append((order, mode.encode() + b' ' + name.encode() + b'\0' + bytes.fromhex(oid)))
        raw = b''.join(row[1] for row in sorted(rows))
        return hashlib.sha1(b'tree ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
    return emit(folders)


def capture(root, out, label, *, archive):
    files, errors, paths = {}, [], []
    for directory, dirs, names in os.walk(root, followlinks=False):
        parent = Path(directory)
        if parent == root and '.git' in dirs:
            dirs.remove('.git')
        for name in list(dirs):
            path = parent / name
            if path.is_symlink():
                errors.append({'path': path.relative_to(root).as_posix(), 'error': 'directory symlink',
                               'target': os.readlink(path)})
                dirs.remove(name)
        for name in names:
            if parent == root and name == '.git':
                continue
            paths.append(parent / name)
    output = zipfile.ZipFile(out / (label + '.zip'), 'x', zipfile.ZIP_DEFLATED, compresslevel=1) if archive else None
    try:
        for path in sorted(paths):
            name = path.relative_to(root).as_posix()
            try:
                raw, row = regular(path)
                files[name] = row
                if output is not None:
                    info = zipfile.ZipInfo(name)
                    info.external_attr = (stat.S_IFREG | (0o755 if row['mode'] == '100755' else 0o644)) << 16
                    info.compress_type = zipfile.ZIP_DEFLATED
                    output.writestr(info, raw, compresslevel=1)
            except Exception as error:
                failure = {'path': name, 'error': type(error).__name__ + ': ' + str(error)}
                if path.is_symlink():
                    failure['symlink_target'] = os.readlink(path)
                errors.append(failure)
    finally:
        if output is not None:
            output.close()
    archive_pin = None
    if archive:
        try:
            with zipfile.ZipFile(out / (label + '.zip')) as checked:
                require(set(checked.namelist()) == set(files), 'archive members differ from complete captured rows')
                for name, row in files.items():
                    digest = hashlib.sha256()
                    count = 0
                    with checked.open(name) as stream:
                        for raw in iter(lambda: stream.read(1024 * 1024), b''):
                            digest.update(raw)
                            count += len(raw)
                    require(count == row['bytes'] and digest.hexdigest() == row['sha256'], 'archive bytes differ: ' + name)
            archive_pin = file_pin(out / (label + '.zip'))
        except Exception as error:
            errors.append({'path': label + '.zip', 'error': type(error).__name__ + ': ' + str(error)})
    frame = {'complete': not errors, 'files': files, 'errors': errors,
             'tree': tree(files) if not errors else None, 'archive': archive_pin}
    save(out / (label + '.json'), frame)
    return frame


def exact_entries(frame, expected):
    require(frame['complete'], 'complete source capture failed')
    require({name: {key: row[key] for key in ('mode', 'git_blob')} for name, row in frame['files'].items()} == expected,
            'complete source bytes or modes differ from the fixed tree')


def compare(before, after, allowed):
    require(before['complete'] and after['complete'], 'incomplete source frame')
    require(set(before['files']) == set(after['files']), 'formatter added or removed source files')
    changes = []
    for name, old in before['files'].items():
        new = after['files'][name]
        require(old['mode'] == new['mode'], 'formatter changed source mode: ' + name)
        changed = any(old[key] != new[key] for key in ('bytes', 'sha256', 'git_blob'))
        if changed:
            changes.append({'path': name, 'before': old, 'after': new, 'allowed': name in allowed})
        if name not in allowed:
            require(old == new, 'formatter changed bytes or physical identity outside the reviewed Rust set: ' + name)
    return changes


def run_stage(owner, out, report, name, argv, seconds, root, env):
    result = owner.run(out, name, argv, seconds, cwd=root, env=env)
    report['commands'].append(result)
    require(result['passed'] is True and result['cleanup_seconds'] == 3 and result['echild'] is True,
            'original bounded owner refused: ' + name)
    require(type(result.get('elapsed_seconds')) in (int, float) and
            math.isfinite(result['elapsed_seconds']) and 0 <= result['elapsed_seconds'] <= seconds and
            type(result.get('cleanup_elapsed_seconds')) in (int, float) and
            math.isfinite(result['cleanup_elapsed_seconds']) and 0 <= result['cleanup_elapsed_seconds'] <= 3,
            'original bounded owner elapsed deadline refused: ' + name)
    return (out / (name + '.stdout')).read_bytes()


def retain_patch(out, before, after):
    patches = []
    with zipfile.ZipFile(out / 'before-source.zip') as old_zip, zipfile.ZipFile(out / 'after-source.zip') as new_zip:
        for name in sorted(set(before['files']) | set(after['files'])):
            old, new = before['files'].get(name), after['files'].get(name)
            if old is not None and new is not None and all(old[key] == new[key] for key in ('bytes', 'sha256')):
                continue
            first = old_zip.read(name) if old is not None else b''
            last = new_zip.read(name) if new is not None else b''
            try:
                patches.extend(difflib.unified_diff(first.decode().splitlines(True), last.decode().splitlines(True),
                    fromfile='a/' + name if old is not None else '/dev/null',
                    tofile='b/' + name if new is not None else '/dev/null'))
            except UnicodeError:
                patches.append('Binary source differs: ' + name + ' ' + json.dumps({'before': pin(first), 'after': pin(last)}, sort_keys=True) + '\n')
    (out / 'formatter.patch').write_text(''.join(patches))


def check_host(contract):
    require(sys.platform == 'linux', 'Linux formatter host required')
    require(os.environ.get('GITHUB_REPOSITORY') == contract['repository'], 'repository differs')
    require(os.environ.get('GITHUB_EVENT_NAME') == 'push', 'only the one explicit push event is admitted')
    require(os.environ.get('GITHUB_REF') == 'refs/heads/' + BRANCH, 'dedicated formatting ref required')
    require(os.environ.get('GITHUB_RUN_ATTEMPT') == '1', 'a rerun cannot reuse the one-attempt format contract')
    require(not GIT_OVERRIDES.intersection(os.environ), 'inherited Git storage/index/worktree overrides refused')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--carrier', type=Path, required=True)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    carrier, source = args.carrier.resolve(strict=True), args.source.resolve(strict=True)
    out = args.out.absolute()
    workspace = Path(os.environ['GITHUB_WORKSPACE']).resolve(strict=True)
    temporary = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    require(carrier == workspace / 'carrier' and source == workspace / 'source', 'fixed isolated checkout paths required')
    require(out == temporary / 'runtime-status-result-rustfmt-h85-v3', 'fixed fresh output path required')
    require(not out.exists(), 'new output required; never repeat an unknown attempt')
    require(carrier != source and not carrier.is_relative_to(source) and not source.is_relative_to(carrier),
            'independent carrier and source checkouts required')
    require(not out.is_relative_to(source) and not out.is_relative_to(carrier), 'evidence must be outside both checkouts')
    out.mkdir(mode=0o700, parents=True)
    report = {'schema': 'runtime.status-result-v2.rustfmt-terminal.v1', 'passed': False,
              'commands': [], 'product_builds_or_tests': False, 'product_native_calls': 0,
              'prior_qualification_transferred': False, 'authors_after_format_pending': True,
              'source': str(source), 'carrier': str(carrier), 'started_monotonic': time.monotonic()}
    before = None
    try:
        contract_raw, _ = regular(carrier / PREFIX / 'contract.json')
        require(hashlib.sha256(contract_raw).hexdigest() == CONTRACT_SHA256, 'format contract differs')
        contract = decode(contract_raw)
        check_host(contract)
        require(contract['schema'] == 'runtime.status-result-v3.rustfmt-input.v1', 'contract schema differs')
        require(contract['format_argv'] == ['cargo', '+1.95.0', 'fmt', '--all'] and
                contract['format_wall_seconds'] == 120 and contract['version_wall_seconds'] == 20 and
                contract['cleanup_seconds'] == 3 and contract['new_format_job_minutes'] == 15,
                'exact format-only command or budgets differ')
        report['contract'] = pin(contract_raw)
        report['workflow_identity'] = {key: os.environ.get(key) for key in
            ('GITHUB_REPOSITORY', 'GITHUB_REF', 'GITHUB_SHA', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT')}
        (out / 'contract.json').write_bytes(contract_raw)
        owner_raw, _ = regular(carrier / contract['owner_path'])
        require(pin(owner_raw) == contract['owner_pin'], 'original owner differs')
        owner = types.ModuleType('fixed_format_owner')
        owner.__file__ = str(carrier / contract['owner_path'])
        exec(compile(owner_raw, owner.__file__, 'exec', dont_inherit=True), owner.__dict__)
        require(owner.CLEANUP_SECONDS == 3, 'original owner cleanup differs')
        env = {key: os.environ[key] for key in ('PATH', 'HOME', 'CARGO_HOME', 'RUSTUP_HOME') if key in os.environ}
        env.update(LANG='C.UTF-8', PYTHONDONTWRITEBYTECODE='1', CARGO_NET_OFFLINE='true',
                   GIT_OPTIONAL_LOCKS='0', GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0', GIT_NO_REPLACE_OBJECTS='1')
        def git(name, *argv):
            return run_stage(owner, out, report, name,
                ['git', '-c', 'protocol.allow=never', '-c', 'core.fsmonitor=false', '-C', str(source), *argv],
                20, source, env)
        carrier_commit = run_stage(owner, out, report, 'carrier-raw-commit',
            ['git', '-c', 'protocol.allow=never', '-C', str(carrier), 'cat-file', 'commit', 'HEAD'], 20, carrier, env)
        require(hashlib.sha1(b'commit ' + str(len(carrier_commit)).encode() + b'\0' + carrier_commit).hexdigest() == os.environ['GITHUB_SHA'],
                'actual carrier differs from the one pushed commit')
        parents = [line.removeprefix(b'parent ').decode() for line in carrier_commit.split(b'\n\n', 1)[0].splitlines() if line.startswith(b'parent ')]
        require(parents == [contract['base_commit']], 'actual sole carrier parent differs')
        require(git('source-head', 'rev-parse', 'HEAD').strip().decode() == contract['base_commit'], 'base head differs')
        require(git('source-tree', 'rev-parse', 'HEAD^{tree}').strip().decode() == contract['base_tree'], 'base tree differs')
        require(not git('source-replaces', 'for-each-ref', '--format=%(refname)', 'refs/replace/').strip(), 'replace refs refused')
        require(not git('source-clean', 'status', '--porcelain=v1', '--untracked-files=all'), 'fresh clean base required')
        base_raw, _ = regular(carrier / contract['base_tree_file'])
        require(pin(base_raw) == contract['base_tree_file_pin'], 'complete base tree input differs')
        base = decode(base_raw)
        require(base['commit'] == contract['base_commit'] and base['tree'] == contract['base_tree'] and
                len(base['files']) == contract['base_file_count'] and tree(base['files']) == base['tree'], 'complete base inventory differs')
        base_frame = capture(source, out, 'base-source', archive=False)
        exact_entries(base_frame, base['files'])
        expected = dict(base['files'])
        require(len(contract['overlays']) == 30, 'complete 30-path overlay required')
        for name, row in contract['overlays'].items():
            relative(name); relative(row['carrier_path'])
            raw, actual = regular(carrier / row['carrier_path'])
            require(pin(raw) == {key: row[key] for key in ('bytes', 'sha256')} and blob(raw) == row['git_blob'], 'overlay differs: ' + name)
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if name not in expected:
                require(not path.exists() and not path.is_symlink(), 'new overlay path exists')
            path.write_bytes(raw)
            path.chmod(0o644)
            expected[name] = {'mode': row['mode'], 'git_blob': row['git_blob']}
        before = capture(source, out, 'before-source', archive=True)
        exact_entries(before, expected)
        require(before['tree'] == contract['format_input_tree'] and len(before['files']) == contract['format_input_files'], 'combined format input tree differs')
        config, _ = regular(source / contract['rustfmt_config']['path'])
        require(pin(config) == {key: contract['rustfmt_config'][key] for key in ('bytes', 'sha256')}, 'original rustfmt config differs')
        rustc = run_stage(owner, out, report, 'rustc-version', ['rustc', '+1.95.0', '--version', '--verbose'], 20, source, env).decode()
        require('release: 1.95.0\n' in rustc and 'host: x86_64-unknown-linux-gnu\n' in rustc, 'exact original Rust host/toolchain required')
        cargo = run_stage(owner, out, report, 'cargo-version', ['cargo', '+1.95.0', '--version'], 20, source, env).decode()
        require(cargo.startswith('cargo 1.95.0 '), 'Cargo version differs')
        fmt = run_stage(owner, out, report, 'rustfmt-version', ['rustfmt', '+1.95.0', '--version'], 20, source, env).decode()
        require(fmt.startswith('rustfmt ') and 'stable' in fmt, 'Rustfmt version output differs')
        run_stage(owner, out, report, 'cargo-format', contract['format_argv'], 120, source, env)
        report['formatter_returned_success'] = True
    except BaseException as error:
        report['error'] = {'type': type(error).__name__, 'message': str(error)}
    finally:
        try:
            after = capture(source, out, 'after-source', archive=True)
            report['after_source_complete'] = after['complete']
            if before is not None:
                observed = []
                for name in sorted(set(before['files']) | set(after['files'])):
                    old, new = before['files'].get(name), after['files'].get(name)
                    if old != new:
                        observed.append({'path': name, 'before': old, 'after': new,
                                         'allowed_rust': name in contract['allowed_rust_paths']})
                save(out / 'all-observed-changes.json', observed)
                retain_patch(out, before, after)
                changes = compare(before, after, set(contract['allowed_rust_paths']))
                report['content_changes'] = changes
                report['passed'] = bool(report.get('formatter_returned_success') is True and 'error' not in report)
        except BaseException as error:
            report['after_capture_or_comparison_error'] = {'type': type(error).__name__, 'message': str(error)}
        report['elapsed_seconds'] = time.monotonic() - report['started_monotonic']
        save(out / 'TERMINAL.json', report)
    print(json.dumps({'passed': report['passed'], 'commands': len(report['commands']),
                      'elapsed_seconds': report['elapsed_seconds'], 'product_native_calls': 0}))
    raise SystemExit(0 if report['passed'] else 1)


if __name__ == '__main__':
    main()
