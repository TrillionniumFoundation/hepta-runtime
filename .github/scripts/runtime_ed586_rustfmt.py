#!/usr/bin/env python3
"""Format one existing Git source with its original Rust 1.95.0 formatter.

This is a formatting transaction. It does not compile, test, import product
Python, execute HIA/native products, regenerate registration, or publish refs.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import subprocess
import sys
import time
import traceback

SOURCE = 'ed5862f72d18a3e2405dc742fbac0fbed515365e'
TREE = '73da9c83cc25cc02525af47352e238cedbd088b3'
SOURCE_PARENT = 'a598790b57b622e50eec175d05212f3ddd30ade1'
CARRIER_PARENT = '666441f58b8da7681f1a11444142f7ceecc05d0a'
BRANCH = 'integration/hia-runtime-pagination-rustfmt-5ff1fe7-h75'
REPOSITORY = 'TrillionniumFoundation/hepta-runtime'
ALLOWED = (
    'build.rs',
    'src/mcp/runtime/fixtures/hia_process_list_page_v1/build.rs',
    'src/mcp/runtime/jobs_inventory_cache.rs',
    'src/mcp/runtime/jobs_inventory_capture.rs',
    'src/mcp/runtime/jobs_inventory_native.rs',
    'src/mcp/runtime/jobs_inventory_native_contract.rs',
    'src/mcp/runtime/jobs_inventory_native_link.rs',
    'src/mcp/runtime/jobs_inventory_native_tests.rs',
    'src/mcp/runtime/jobs_inventory_source.rs',
)
CARRIER_PATHS = (
    '.github/scripts/runtime_ed586_rustfmt.py',
    '.github/transport/runtime-ed586-rustfmt/contract.json',
    '.github/workflows/runtime-ed586-rustfmt.yml',
    '.github/workflows/cloud-compute.yml',
)
GIT_OVERRIDES = {
    'GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE',
    'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES',
    'GIT_NAMESPACE', 'GIT_REPLACE_REF_BASE', 'GIT_CONFIG_COUNT',
    'GIT_CONFIG_PARAMETERS', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM',
    'GIT_CEILING_DIRECTORIES', 'GIT_NO_REPLACE_OBJECTS',
}
MAX_FILE_BYTES = 1 << 30


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def dump(path: Path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def native9(st):
    return [st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_uid,
            st.st_gid, st.st_size, st.st_mtime_ns, st.st_ctime_ns]


def capture(path: Path, retained: Path | None = None, *, owned=True):
    require(path.is_absolute() and path.resolve(strict=True) == path, f'noncanonical file: {path}')
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, f'not an independent regular file: {path}')
    require(not owned or before.st_uid == os.geteuid(), f'file owner differs: {path}')
    require(0 <= before.st_size <= MAX_FILE_BYTES, f'file extent rejected: {path}')
    first = native9(before)
    h256 = hashlib.sha256()
    hgit = hashlib.sha1(b'blob ' + str(before.st_size).encode() + b'\0')
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    out = None
    size = 0
    try:
        require(native9(os.fstat(fd)) == first, f'file changed while opening: {path}')
        if retained is not None:
            retained.parent.mkdir(parents=True, exist_ok=True)
            out = retained.open('xb')
        while True:
            raw = os.read(fd, 1 << 20)
            if not raw:
                break
            size += len(raw)
            require(size <= MAX_FILE_BYTES, f'file grew beyond the read bound: {path}')
            h256.update(raw)
            hgit.update(raw)
            if out is not None:
                out.write(raw)
        require(size == before.st_size and native9(os.fstat(fd)) == first,
                f'file changed during full read: {path}')
        require(native9(path.lstat()) == first, f'file changed after full read: {path}')
    finally:
        if out is not None:
            out.close()
        os.close(fd)
    return {'bytes': size, 'sha256': h256.hexdigest(), 'git_blob': hgit.hexdigest(),
            'mode': '100755' if before.st_mode & 0o111 else '100644', 'native9': first}


def safe_relative(name):
    return (type(name) is str and bool(name) and '\x00' not in name
            and not PurePosixPath(name).is_absolute()
            and '/'.join(PurePosixPath(name).parts) == name
            and all(part not in ('', '.', '..', '.git') for part in name.split('/')))


def parse_tree(raw):
    require(not raw or raw.endswith(b'\0'), 'tree stream is not NUL terminated')
    rows = {}
    for line in raw.split(b'\0'):
        if not line:
            continue
        meta, name_raw = line.split(b'\t', 1)
        mode, kind, oid, size = meta.split()
        name = name_raw.decode('utf-8')
        require(safe_relative(name) and name not in rows, 'invalid or repeated Git path')
        require(mode in (b'100644', b'100755') and kind == b'blob', 'nonregular Git member')
        require(re.fullmatch(rb'[0-9a-f]{40}', oid) is not None, 'invalid Git object name')
        rows[name] = {'mode': mode.decode(), 'git_blob': oid.decode(), 'bytes': int(size)}
    return rows


def source_frame(root: Path, rows, retained: Path | None = None):
    files = {}
    for name in sorted(rows):
        files[name] = capture(root / name, retained / name if retained is not None and name in ALLOWED else None)
    return files


def admit_frame(frame, rows):
    require(set(frame) == set(rows), 'source inventory differs')
    for name, row in rows.items():
        require(all(frame[name][key] == row[key] for key in ('mode', 'bytes', 'git_blob')),
                f'checkout differs from the exact Git blob: {name}')


def compare_frames(before, after, allowed=ALLOWED):
    require(set(before) == set(after), 'source file set changed')
    require(set(allowed) <= set(before), 'formatting allowance contains an absent file')
    changed = []
    for name in sorted(before):
        old, new = before[name], after[name]
        require(old['mode'] == new['mode'] and old['native9'][2:6] == new['native9'][2:6],
                f'formatting changed file mode, link count, or ownership: {name}')
        if old != new:
            require(name in allowed, f'formatting changed an unauthorized source or identity: {name}')
        if any(old[key] != new[key] for key in ('bytes', 'sha256', 'git_blob')):
            changed.append(name)
    return changed


def git_environment():
    bad = sorted(key for key in os.environ if key in GIT_OVERRIDES
                 or key.startswith(('GIT_CONFIG_KEY_', 'GIT_CONFIG_VALUE_')))
    require(not bad, 'inherited Git storage/configuration overrides: ' + ','.join(bad))
    return {**os.environ, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
            'GIT_CONFIG_SYSTEM': '/dev/null', 'GIT_NO_REPLACE_OBJECTS': '1',
            'GIT_NO_LAZY_FETCH': '1', 'GIT_OPTIONAL_LOCKS': '0'}


def git(root, *args):
    return subprocess.check_output(['git', '-c', 'protocol.allow=never', '-c', 'core.fsmonitor=false',
                                    '-c', 'core.hooksPath=/dev/null', '-C', str(root), *args],
                                   env=git_environment(), timeout=30)


def repository_identity(root):
    require(root.is_dir() and root.resolve(strict=True) == root, 'repository path is not canonical')
    require((root / '.git').is_dir() and not (root / '.git').is_symlink(), 'repository has no private ordinary Git directory')
    require(not (root / '.git/objects/info/alternates').exists(), 'shared object alternate rejected')
    require(not git(root, 'for-each-ref', '--format=%(refname)', 'refs/replace/'), 'Git replace refs rejected')
    config = git(root, 'config', '--local', '--list').decode()
    require('promisor=true' not in config.lower() and 'partialclone' not in config.lower(), 'partial Git object source rejected')
    return {'head': git(root, 'rev-parse', 'HEAD').decode().strip(),
            'tree': git(root, 'rev-parse', 'HEAD^{tree}').decode().strip(),
            'raw_commit_sha256': hashlib.sha256(git(root, 'cat-file', 'commit', 'HEAD')).hexdigest(),
            'shallow': git(root, 'rev-parse', '--is-shallow-repository').decode().strip(),
            'index': capture(root / '.git/index'), 'HEAD': capture(root / '.git/HEAD'),
            'config': capture(root / '.git/config')}


def physical_inventory(root):
    result = []
    for directory, dirs, files in os.walk(root, followlinks=False):
        p = Path(directory)
        if p == root:
            dirs[:] = [d for d in dirs if d != '.git']
        for name in dirs:
            require(not (p / name).is_symlink(), f'symlink directory appeared: {p / name}')
        for name in files:
            result.append((p / name).relative_to(root).as_posix())
    return sorted(result)


def clear_owned_group(group):
    """Reap/terminate only the new process group created by this controller."""
    reaped = []
    observed = False
    for action in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(group, 0)
        except ProcessLookupError:
            return {'observed_after_direct_child_exit': observed, 'remaining': False, 'reaped': reaped}
        observed = True
        try:
            os.killpg(group, action)
        except ProcessLookupError:
            continue
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                while True:
                    pid, status = os.waitpid(-group, os.WNOHANG)
                    if pid == 0:
                        break
                    reaped.append({'pid': pid, 'status': status})
            except ChildProcessError:
                pass
            try:
                os.killpg(group, 0)
            except ProcessLookupError:
                return {'observed_after_direct_child_exit': observed, 'remaining': False, 'reaped': reaped}
            time.sleep(0.01)
    return {'observed_after_direct_child_exit': observed, 'remaining': True, 'reaped': reaped}


def owned_command(argv, cwd, evidence, name, *, timeout, env=None):
    started = time.monotonic()
    record = {'argv': argv, 'cwd': str(cwd), 'timeout_seconds': timeout,
              'started_unix_ns': time.time_ns(), 'timed_out': False}
    with (evidence / (name + '.stdout')).open('xb') as out, (evidence / (name + '.stderr')).open('xb') as err:
        process = subprocess.Popen(argv, cwd=cwd, env=env, stdout=out, stderr=err,
                                   stdin=subprocess.DEVNULL, start_new_session=True)
        record['pid'] = process.pid
        try:
            record['proc_start_ticks'] = Path(f'/proc/{process.pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
        except FileNotFoundError:
            record['proc_start_ticks'] = None
            record['proc_identity_observation'] = 'process completed before this observation'
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            record['timed_out'] = True
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=3)
        finally:
            record['returncode'] = process.poll()
            record['wall_seconds'] = time.monotonic() - started
            record['group_cleanup'] = clear_owned_group(process.pid)
            record['remaining_process_group'] = record['group_cleanup']['remaining']
            for suffix in ('stdout', 'stderr'):
                stream = evidence / (name + '.' + suffix)
                data = stream.read_bytes()
                record[suffix] = {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
            dump(evidence / (name + '.command.json'), record)
    require(not record['remaining_process_group'], f'command left a process group: {name}')
    require(not record['group_cleanup']['observed_after_direct_child_exit'], f'command required residual group cleanup: {name}')
    require(not record['timed_out'] and record['returncode'] == 0, f'command failed: {name}')
    return record


def run(source, evidence, contract):
    require(evidence.is_absolute() and evidence == Path(os.environ['RUNNER_TEMP']).resolve() / 'hia-ed586-rustfmt-h75', 'evidence output path differs')
    require(evidence.parent.is_dir() and not evidence.exists(), 'evidence destination is not fresh')
    evidence.mkdir(mode=0o700, parents=False, exist_ok=False)
    report = {'schema': 'hia-runtime-ed586-rustfmt-transaction-v1', 'status': 'FAILED',
              'source': SOURCE, 'source_tree': TREE, 'allowed_changes': list(ALLOWED),
              'commands': [], 'errors': [], 'product_compilation_executed': False,
              'product_tests_executed': False, 'hia_or_product_native_executed': False,
              'registration_regenerated': False, 'product_refs_written': False,
              'qualification_awarded': False, 'rustfmt_executed': False,
              'registration_pins_remain_bound_to_original_ed586_bytes': True}
    before = None
    rows = None
    identity_before = None
    try:
        require(os.environ.get('GITHUB_REPOSITORY') == REPOSITORY, 'repository context differs')
        require(os.environ.get('GITHUB_EVENT_NAME') == 'push', 'only the single branch creation push is allowed')
        require(os.environ.get('GITHUB_REF') == 'refs/heads/' + BRANCH, 'ref context differs')
        require(os.environ.get('GITHUB_RUN_ATTEMPT') == '1', 'rerun is outside this transaction')
        event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())
        require(event.get('created') is True and event.get('deleted') is False and event.get('forced') is False,
                'the first non-force branch-creation push is required')
        require(event.get('after') == os.environ.get('GITHUB_SHA'), 'event and carrier commit differ')
        require(source == Path(os.environ['GITHUB_WORKSPACE']).resolve() / 'source', 'source checkout path differs')
        require(evidence == Path(os.environ['RUNNER_TEMP']).resolve() / 'hia-ed586-rustfmt-h75', 'evidence path differs')
        require(contract['source'] == SOURCE and contract['tree'] == TREE and contract['carrier_parent'] == CARRIER_PARENT,
                'frozen contract identity differs')
        require(tuple(contract['allowed_changes']) == ALLOWED, 'formatting allowance differs')
        require(hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == contract['controller_sha256'], 'controller bytes differ')
        report['boot_id'] = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        report['run_id'] = os.environ['GITHUB_RUN_ID']
        report['run_attempt'] = 1
        libc = ctypes.CDLL(None, use_errno=True)
        require(libc.prctl(36, 1, 0, 0, 0) == 0, 'could not establish child-subreaper ownership')
        carrier = Path(__file__).resolve().parents[2]
        carrier_identity = repository_identity(carrier)
        require(carrier_identity['head'] == os.environ['GITHUB_SHA'], 'carrier checkout differs')
        raw_carrier = git(carrier, 'cat-file', 'commit', 'HEAD')
        parents = [line[7:].decode() for line in raw_carrier.split(b'\n\n', 1)[0].splitlines() if line.startswith(b'parent ')]
        require(parents == [CARRIER_PARENT], 'carrier does not have the exact existing sole parent')
        actual_paths = git(carrier, 'diff-tree', '--no-commit-id', '--name-only', '-r', CARRIER_PARENT, 'HEAD').decode().splitlines()
        require(sorted(actual_paths) == sorted(CARRIER_PATHS), 'carrier changed an unexpected path')
        report['carrier'] = carrier_identity
        identity_before = repository_identity(source)
        require(identity_before['head'] == SOURCE and identity_before['tree'] == TREE, 'source checkout identity differs')
        require(identity_before['raw_commit_sha256'] == contract['raw_commit_sha256'], 'original source commit bytes differ')
        require(not git(source, 'status', '--porcelain=v1', '--untracked-files=all'), 'source checkout is not initially clean')
        raw_tree = git(source, 'ls-tree', '-rzl', SOURCE)
        (evidence / 'source-ls-tree.z').write_bytes(raw_tree)
        rows = parse_tree(raw_tree)
        require(len(rows) == 12566 and sum(row['bytes'] for row in rows.values()) == 498237608, 'complete source inventory differs')
        require(physical_inventory(source) == sorted(rows), 'physical source paths differ from Git')
        require(not any(name.startswith('.cargo/') for name in rows), 'unexpected source Cargo configuration')
        require([name for name in rows if Path(name).name in ('rustfmt.toml', '.rustfmt.toml')] == ['rustfmt.toml'], 'formatter configuration inventory differs')
        before = source_frame(source, rows, evidence / 'before')
        dump(evidence / 'SOURCE_BEFORE.json', before)
        admit_frame(before, rows)
        for name, expected in contract['selected_inputs'].items():
            require(all(before[name][key] == expected[key] for key in ('bytes', 'sha256', 'git_blob', 'mode')), f'pinned formatting input differs: {name}')
        dump(evidence / 'GIT_BEFORE.json', identity_before)
        for name in ('Cargo.toml', 'Cargo.lock', 'rustfmt.toml'):
            capture(source / name, evidence / 'configuration' / name)
        inherited = [name for name in os.environ if name in ('RUSTFMT', 'RUSTC', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER')]
        require(not inherited, 'unexpected inherited Rust executable overrides')
        install = ['rustup', 'toolchain', 'install', '1.95.0', '--profile', 'minimal', '--component', 'rustfmt']
        report['commands'].append(owned_command(install, evidence, evidence, '01-install-original-rust', timeout=300))
        tool_paths = {}
        for tool in ('cargo', 'rustc', 'rustfmt', 'cargo-fmt'):
            name = '02-path-' + tool
            report['commands'].append(owned_command(['rustup', 'which', '--toolchain', '1.95.0', tool], evidence, evidence, name, timeout=30))
            path = Path((evidence / (name + '.stdout')).read_text().strip()).resolve(strict=True)
            tool_paths[tool] = str(path)
            report.setdefault('tool_inputs', {})[tool] = {'path': str(path), **capture(path, owned=False)}
        require(len({str(Path(path).parent) for path in tool_paths.values()}) == 1, 'toolchain executable directories differ')
        report['commands'].append(owned_command([tool_paths['rustc'], '-vV'], evidence, evidence, '03-rustc-version', timeout=30))
        rust_version = (evidence / '03-rustc-version.stdout').read_text()
        require('\nrelease: 1.95.0\n' in '\n' + rust_version, 'compiler toolchain release differs')
        report['commands'].append(owned_command([tool_paths['cargo'], '-Vv'], evidence, evidence, '04-cargo-version', timeout=30))
        require((evidence / '04-cargo-version.stdout').read_text().startswith('cargo 1.95.0 '), 'Cargo release differs')
        report['commands'].append(owned_command([tool_paths['rustfmt'], '--version'], evidence, evidence, '05-rustfmt-version', timeout=30))
        require((evidence / '05-rustfmt-version.stdout').read_text().startswith('rustfmt '), 'formatter version is missing')
        private_home = evidence.parent / 'hia-ed586-rustfmt-cargo-home-h75'
        private_home.mkdir(mode=0o700, exist_ok=False)
        tool_env = dict(os.environ)
        for key in list(tool_env):
            if key.startswith(('CARGO_', 'RUSTFLAGS', 'RUSTDOCFLAGS')) or key in ('RUSTUP_TOOLCHAIN', 'RUSTFMT'):
                del tool_env[key]
        tool_env.update({'PATH': str(Path(tool_paths['cargo']).parent) + os.pathsep + os.environ['PATH'],
                         'CARGO_HOME': str(private_home), 'CARGO_NET_OFFLINE': 'true',
                         'RUSTFMT': tool_paths['rustfmt'], 'GIT_OPTIONAL_LOCKS': '0'})
        report['formatter_environment'] = {key: tool_env[key] for key in ('CARGO_HOME', 'CARGO_NET_OFFLINE', 'RUSTFMT')}
        report['rustfmt_executed'] = True
        report['commands'].append(owned_command([tool_paths['cargo'], 'fmt', '--all'], source, evidence, '06-original-cargo-fmt', timeout=180, env=tool_env))
        middle = source_frame(source, rows)
        report['changed_paths'] = compare_frames(before, middle)
        require(physical_inventory(source) == sorted(rows), 'formatting created or removed a source path')
        report['commands'].append(owned_command([tool_paths['cargo'], 'fmt', '--all', '--', '--check'], source, evidence, '07-original-cargo-fmt-check', timeout=180, env=tool_env))
        report['status'] = 'SUCCESS'
    except BaseException as exc:
        report['errors'].append({'phase': 'format', 'type': type(exc).__name__, 'message': str(exc)})
        (evidence / 'exception.txt').write_text(traceback.format_exc())
    finally:
        if rows is not None:
            try:
                after = source_frame(source, rows, evidence / 'after')
                dump(evidence / 'SOURCE_AFTER.json', after)
                require(before is not None, 'no admitted complete source preimage')
                patch = git(source, 'diff', '--binary', '--no-ext-diff', '--no-textconv', SOURCE, '--')
                (evidence / 'formatting.patch').write_bytes(patch)
                report['patch'] = {'bytes': len(patch), 'sha256': hashlib.sha256(patch).hexdigest()}
                report['observed_content_changes'] = [name for name in before if any(before[name][key] != after[name][key] for key in ('bytes', 'sha256', 'git_blob'))]
                for name in report['observed_content_changes']:
                    if name not in ALLOWED:
                        original = git(source, 'cat-file', 'blob', SOURCE + ':' + name)
                        prior = evidence / 'unauthorized-before' / name
                        prior.parent.mkdir(parents=True, exist_ok=True)
                        prior.write_bytes(original)
                        capture(source / name, evidence / 'unauthorized-after' / name)
                identity_after = repository_identity(source)
                dump(evidence / 'GIT_AFTER.json', identity_after)
                require(identity_after == identity_before, 'Git HEAD/tree/index/configuration changed')
                report['changed_paths'] = compare_frames(before, after)
                require(physical_inventory(source) == sorted(rows), 'final physical inventory differs')
            except BaseException as exc:
                report['status'] = 'FAILED'
                report['errors'].append({'phase': 'final-custody', 'type': type(exc).__name__, 'message': str(exc)})
        try:
            while True:
                pid, status = os.waitpid(-1, os.WNOHANG)
                require(pid != 0, 'live adopted command child remains')
                report.setdefault('adopted_children_reaped', []).append({'pid': pid, 'status': status})
        except ChildProcessError:
            report['children_terminal'] = 'ECHILD'
        except BaseException as exc:
            report['status'] = 'FAILED'
            report['errors'].append({'phase': 'cleanup', 'type': type(exc).__name__, 'message': str(exc)})
        if report['errors']:
            report['status'] = 'FAILED'
        report['ended_unix_ns'] = time.time_ns()
        dump(evidence / 'RESULT.json', report)
        members = {}
        for path in sorted(evidence.rglob('*')):
            if path.is_file():
                raw = path.read_bytes()
                members[path.relative_to(evidence).as_posix()] = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
        dump(evidence / 'EVIDENCE_MANIFEST.json', {'files': members})
        print(json.dumps({'status': report['status'], 'source': SOURCE,
                          'changed_paths': report.get('changed_paths'), 'errors': report['errors'],
                          'product_compilation_executed': False, 'product_tests_executed': False,
                          'hia_or_product_native_executed': False, 'product_refs_written': False}, sort_keys=True))
    return 0 if report['status'] == 'SUCCESS' else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--evidence', type=Path, required=True)
    args = parser.parse_args()
    contract_path = Path(__file__).resolve().parents[1] / 'transport/runtime-ed586-rustfmt/contract.json'
    contract = json.loads(contract_path.read_bytes())
    return run(args.source, args.evidence, contract)


if __name__ == '__main__':
    raise SystemExit(main())
