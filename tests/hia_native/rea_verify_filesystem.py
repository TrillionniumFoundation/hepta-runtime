#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare actual public REA filesystem admission with unchanged Rust code.

Both implementations inspect the same real files, path spellings, and ordered
root lists. The reference executable must come from the complete, pinned
original source builder. This gate does not substitute component responses or
private selectors for the normal MCP process.
"""
from pathlib import Path
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCHEMA = 'hepta.runtime.public-rea-verify.filesystem-original-differential.v1'
LIMIT = 8 * 1024 * 1024


def require(value, message):
    if not value:
        raise AssertionError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(path):
    raw = path.read_bytes()
    return {'bytes': len(raw), 'sha256': sha(raw)}


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'))


def resources(pid):
    prefix = Path('/proc') / str(pid)
    children = []
    for entry in Path('/proc').iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            fields = (entry / 'stat').read_text().rsplit(')', 1)[1].split()
        except (FileNotFoundError, ProcessLookupError):
            continue
        if int(fields[1]) == pid:
            children.append(entry.name)
    return {**{kind: sorted(os.listdir(prefix / kind)) for kind in ('fd', 'task')},
            'children': sorted(children)}


def snapshot(root):
    """Observe every fixture inode, including links and nonregular entries."""
    rows = {}
    pending = [root]
    while pending:
        folder = pending.pop()
        for entry in sorted(os.scandir(folder), key=lambda item: item.name):
            path = Path(entry.path)
            meta = path.lstat()
            row = {name: getattr(meta, name) for name in (
                'st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
                'st_size', 'st_mtime_ns', 'st_ctime_ns')}
            if stat.S_ISREG(meta.st_mode):
                row['sha256'] = sha(path.read_bytes())
            elif stat.S_ISLNK(meta.st_mode):
                row['target'] = os.readlink(path)
            elif stat.S_ISDIR(meta.st_mode):
                pending.append(path)
            rows[path.relative_to(root).as_posix()] = row
    return rows


def make_cases(out, valid):
    fixtures = out / 'fixtures'
    fixtures.mkdir()
    files = fixtures / 'workspace'
    files.mkdir()
    other = fixtures / 'outside'
    other.mkdir()
    (files / 'nested').mkdir()
    (files / 'nested/deeper').mkdir()
    regular = files / 'record.json'
    regular.write_bytes(valid)
    (files / 'nested/record.json').write_bytes(valid)
    (files / 'nested/deeper/record.json').write_bytes(valid)
    (other / 'record.json').write_bytes(valid)
    readonly = files / 'readonly.json'
    readonly.write_bytes(valid)
    readonly.chmod(0o400)
    os.link(readonly, files / 'hardlink.json')
    weird = '雪"\n\t😀.json'
    (files / weird).write_bytes(valid)
    (files / ('z' * 255)).write_bytes(valid)
    (files / 'empty.json').write_bytes(b'')
    (files / 'invalid-utf8.json').write_bytes(b'\xff')
    (files / 'limit.json').write_bytes(valid + b' ' * (LIMIT - len(valid)))
    (files / 'over-limit.json').write_bytes(valid + b' ' * (LIMIT + 1 - len(valid)))
    os.symlink('record.json', files / 'file-link')
    os.symlink('../outside/record.json', files / 'outside-link')
    os.symlink('missing.json', files / 'dangling-link')
    os.symlink('nested', files / 'directory-link')
    os.symlink(str(files), fixtures / 'root-link')
    os.symlink('self-link', files / 'self-link')
    os.mkfifo(files / 'fifo', 0o600)
    # An unbound Unix socket inode is enough to exercise descriptor admission;
    # this fixture does not need a network or an executing socket server.
    os.mknod(files / 'socket', stat.S_IFSOCK | 0o600)

    groups = []

    def group(name, roots, cases):
        groups.append({'name': name, 'roots': roots, 'cases': [
            {'label': label, 'path': path, 'expected_ok': expected}
            for label, path, expected in cases]})

    p, f, q = str(files), str(regular), str(fixtures)
    group('ordinary-root', [p], [
        ('regular-evidence', f, True),
        ('nested-evidence', p + '/nested/deeper/record.json', True),
        ('read-only-regular', str(readonly), True),
        ('read-only-hardlink', p + '/hardlink.json', True),
        ('unicode-quote-newline-tab', p + '/' + weird, True),
        ('name-255-bytes', p + '/' + 'z' * 255, True),
        ('name-256-bytes', p + '/' + 'z' * 256, False),
        ('directory-name-256-bytes', p + '/' + 'z' * 256 + '/record.json', False),
        ('absolute-double-slash', '/' + f, True),
        ('duplicate-separators', p + '///nested//record.json', True),
        ('dot-normalization', p + '/./nested/./record.json', True),
        ('final-dot-normalization', f + '/.', True),
        ('trailing-separator-normalization', f + '/', True),
        ('empty-relative-path', '', False),
        ('relative-path', 'record.json', False),
        ('relative-dot-path', './record.json', False),
        ('relative-parent-path', '../record.json', False),
        ('parent-inside-root', p + '/nested/../record.json', False),
        ('parent-before-root', q + '/outside/../workspace/record.json', False),
        ('parent-outside-root', p + '/../outside/record.json', False),
        ('workspace-root-is-not-file', p, False),
        ('root-dot-is-not-file', p + '/.', False),
        ('outside-root', str(other / 'record.json'), False),
        ('text-prefix-is-not-component-prefix', p + '-sibling/record.json', False),
        ('missing-file', p + '/missing.json', False),
        ('missing-directory', p + '/missing/record.json', False),
        ('file-used-as-directory', f + '/child', False),
        ('directory-used-as-file', p + '/nested', False),
        ('in-root-file-symlink', p + '/file-link', False),
        ('outside-file-symlink', p + '/outside-link', False),
        ('dangling-file-symlink', p + '/dangling-link', False),
        ('looping-file-symlink', p + '/self-link', False),
        ('directory-symlink', p + '/directory-link/record.json', False),
        ('nonblocking-fifo-regularity', p + '/fifo', False),
        ('unix-socket-inode-regularity', p + '/socket', False),
        ('nul-final-component', p + '/record\0.json', False),
        ('nul-directory-component', p + '/bad\0/record.json', False),
        ('nul-and-parent-error-order', p + '/bad\0/../record.json', False),
        ('empty-file', p + '/empty.json', False),
        ('invalid-utf8-file', p + '/invalid-utf8.json', False),
        ('exact-eight-MiB', p + '/limit.json', True),
        ('eight-MiB-plus-one', p + '/over-limit.json', False),
    ])
    group('no-roots', [], [('no-roots-absolute', f, False),
                           ('relative-precedes-no-roots', 'record.json', False)])
    group('relative-root-first', ['relative-root', p], [
        ('relative-root-before-match', f, False),
        ('relative-path-before-invalid-root', 'record.json', False)])
    group('relative-root-after-match', [p, 'relative-root'], [
        ('first-matched-root-wins', f, True),
        ('later-invalid-root-is-observed-without-match', str(other / 'record.json'), False)])
    group('empty-root-first', ['', p], [('empty-root-before-match', f, False)])
    group('empty-root-after-match', [p, ''], [('empty-root-after-match', f, True)])
    group('unmatched-roots', [q + '/unrelated', p], [('nonmatching-root-is-skipped', f, True)])
    group('duplicate-roots', [p, p], [('duplicate-roots-preserve-first-match', f, True)])
    group('root-trailing-slash', [p + '///'], [('root-trailing-separators', f, True)])
    group('root-dot-components', [p + '/.'], [('root-dot-component-normalization', f, True)])
    group('ordered-nested-root', [p + '/nested', p], [
        ('nested-root-first', p + '/nested/record.json', True),
        ('nested-root-skipped-for-sibling', f, True),
        ('first-matching-root-equals-file-path', p + '/nested', False)])
    group('broader-root-first', [q, p], [('broader-root-first', f, True)])
    group('root-symlink', [q + '/root-link', q], [
        ('symlink-policy-root-no-fallback', q + '/root-link/record.json', False)])
    group('missing-root', [q + '/missing-root', q], [
        ('missing-policy-root-no-fallback', q + '/missing-root/record.json', False)])
    group('file-as-root', [f, p], [('non-directory-policy-root-no-fallback', f + '/child', False)])
    group('nul-root', [p + '\0', p], [
        ('matched-root-nul', p + '\0/record.json', False),
        ('unmatched-root-nul-is-skipped', f, True)])
    group('absolute-system-root', ['/'], [('system-root-descriptor-walk', f, True)])
    longroot = q + '/' + '/'.join(['d' * 200] * 23)
    group('long-root-matched', [longroot, p], [
        ('over-PATH_MAX-root-context', longroot + '/record.json', False)])
    group('long-root-unmatched', [longroot, p], [('over-PATH_MAX-unmatched-root-skipped', f, True)])
    return fixtures, groups


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('elf', 'oracle_manifest', 'core_manifest', 'output'):
        parser.add_argument('--' + name.replace('_', '-'), type=Path, required=True)
    for name in ('elf', 'oracle_manifest', 'core_manifest'):
        parser.add_argument('--' + name.replace('_', '-') + '-sha256', required=True)
    args = parser.parse_args()
    elf = args.elf.resolve(strict=True)
    require(pin(elf)['sha256'] == args.elf_sha256, 'complete public executable identity')
    raw_manifest = args.oracle_manifest.read_bytes()
    require(sha(raw_manifest) == args.oracle_manifest_sha256, 'complete original build manifest identity')
    original = json.loads(raw_manifest)
    require(original['passed'] and original['four_original_source_files_byte_identical']
            and original['all_original_dependency_versions_and_checksums'], 'complete original construction')
    source_pins = original['source_inputs']
    require(all(pin(ROOT / name) == expected for name, expected in source_pins.items()),
            'original source closure changed')
    executable = Path(original['executable']['path'])
    expected_executable = {key: original['executable'][key] for key in ('bytes', 'sha256')}
    require(pin(executable) == expected_executable, 'actual fresh original executable identity')
    require(pin(args.core_manifest)['sha256'] == args.core_manifest_sha256,
            'complete actual native file-core manifest identity')
    core_source = ROOT / 'tests/hia_native/rea_verify_core.py'
    core_source_pin = pin(core_source)
    config_source = ROOT / 'src/mcp/runtime/config.rs'
    config_source_pin = pin(config_source)
    sys.path.insert(0, str(core_source.parent))
    from rea_verify_core import Core
    fixture_source = ROOT / 'qualification/rea_public_verify_original_v1/original-requests.jsonl.gz'
    fixture_pin = pin(fixture_source)
    rows = [json.loads(line) for line in gzip.decompress(fixture_source.read_bytes()).split(b'\n') if line]
    valid = next(row['record_json'].encode() for row in rows
                 if row['operation'] == 'verify' and row['label'] == 'original-node-reference')
    session_source = ROOT / 'tests/hia_native/combined259_retained_routes/run.py'
    session_pin = pin(session_source)
    self_pin = pin(Path(__file__))
    spec = importlib.util.spec_from_file_location('rea_filesystem_public_session', session_source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    report = dict(schema=SCHEMA, status='RUNNING', elf=pin(elf),
                  oracle_manifest_sha256=args.oracle_manifest_sha256,
                  oracle_executable=expected_executable, original_source_inputs=source_pins,
                  fixture_source=fixture_pin, session_source=session_pin, control_source=self_pin,
                  core_manifest_sha256=args.core_manifest_sha256, core_transport_source=core_source_pin,
                  original_config_validation_source=config_source_pin,
                  actual_public_initialize_and_tools_call=True, private_selectors_used=False,
                  complete_fresh_build_proven=False, original_full_mcp_service_executed=False,
                  whole_runtime_replaced=False, old_path_removed=False, cases=[], groups=[],
                  file_core_cases=[], configuration_refusals=[],
                  filesystem_mutation_races_qualified=False, uid=os.geteuid())
    report['native_worker_retirement_observer'] = 'kernel process PPid snapshot'

    def save():
        report['seconds'] = time.monotonic() - started
        (out / 'result.json').write_text(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + '\n')

    save()
    try:
        fixtures, groups = make_cases(out, valid)
        before = snapshot(fixtures)
        (out / 'fixtures-before.json').write_text(json.dumps(before, sort_keys=True, indent=2) + '\n')
        requests = []
        for group in groups:
            for case in group['cases']:
                case['ordinal'] = len(requests)
                requests.append(dict(operation='path', ordinal=case['ordinal'], label=case['label'],
                                     path=case['path'], roots=group['roots']))
        wire = b''.join(compact(query).encode() + b'\n' for query in requests)
        (out / 'original-requests.jsonl').write_bytes(wire)
        completed = subprocess.run([str(executable), str(fixtures)], input=wire,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        (out / 'original-results.jsonl').write_bytes(completed.stdout)
        (out / 'original.stderr').write_bytes(completed.stderr)
        require(completed.returncode == 0, ('actual original filesystem process', completed.returncode))
        answers = [json.loads(line) for line in completed.stdout.split(b'\n') if line]
        require(len(answers) == len(requests), 'complete actual original answer extent')
        for query, answer in zip(requests, answers, strict=True):
            require(all(query[key] == answer[key] for key in ('operation', 'ordinal', 'label')),
                    ('actual original answer correspondence', query['ordinal']))
        require(snapshot(fixtures) == before, 'original verifier changed an admitted fixture')
        report['original_process_exit'] = completed.returncode
        report['original_requests'] = pin(out / 'original-requests.jsonl')
        report['original_results'] = pin(out / 'original-results.jsonl')
        before_resources = resources(os.getpid())
        core = Core(args.core_manifest, args.core_manifest_sha256)
        try:
            for group in groups:
                for case in group['cases']:
                    expected = answers[case['ordinal']]['result']
                    require(expected['ok'] is case['expected_ok'],
                            ('independent fixture expectation differs from original', case, expected))
                    status, body, detail = core.run(case['path'], group['roots'])
                    current_resources = resources(os.getpid())
                    row = dict(label=case['label'], ordinal=case['ordinal'], group=group['name'],
                               roots=group['roots'], path=case['path'], original=expected,
                               native_status=status, native_text_hex=body.hex(), detail=detail,
                               resources=current_resources, passed=status == (1 if expected['ok'] else 2)
                               and body.hex() == expected['text_hex'] and current_resources == before_resources)
                    report['file_core_cases'].append(row)
                    save()
                    require(row['passed'], ('actual file-core original differential or resource lifetime', row))
        finally:
            core.close()
        require(resources(os.getpid()) == before_resources,
                'complete native file-core mapping and descriptor retirement')
        for group in groups:
            folder = out / group['name']
            folder.mkdir()
            host = dict(ssh_target='unused-rea-filesystem-fixture', platform='linux', remote_state_dir='/remote',
                        execution_mode='isolated', allow_execute=False, allow_write=False,
                        allowed_read_path_prefixes=[], allowed_write_path_prefixes=[])
            config = folder / 'config.json'
            config.write_text(compact(dict(state_dir=str(folder / 'state'),
                                           controller_workspace_roots=group['roots'], hosts={'fixture': host})))
            invalid_root = next((root for root in group['roots'] if not root.startswith('/')), None)
            if invalid_root is not None:
                # RuntimeConfig::validate rejects this configuration before
                # the original handler can observe its ordered roots. The
                # handler semantics were still executed in the core lane.
                refused = subprocess.run([str(elf), '--runtime-config', str(config)], cwd=folder,
                                         env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, input=b'',
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=40)
                (folder / 'stdout').write_bytes(refused.stdout)
                (folder / 'stderr').write_bytes(refused.stderr)
                wanted = ('controller workspace root `' + invalid_root + '` must be absolute\n').encode()
                row = dict(group=group['name'], roots=group['roots'], exit_code=refused.returncode,
                           stdout_hex=refused.stdout.hex(), stderr_hex=refused.stderr.hex(),
                           handler_reached=False, original_config_process_executed=False,
                           expectation_source='unchanged RuntimeConfig::validate source',
                           passed=refused.returncode == 78 and refused.stdout == b'' and refused.stderr == wanted)
                report['configuration_refusals'].append(row)
                save()
                require(row['passed'], ('normal configuration refusal before handler admission', row))
                continue
            session = None
            resource_baseline = None
            try:
                session = module.Session(elf, config, folder / 'session', {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
                for case in group['cases']:
                    ordinal = case['ordinal']
                    expected = answers[ordinal]['result']
                    require(expected['ok'] is case['expected_ok'],
                            ('independent fixture expectation differs from original', case, expected))
                    response = session.call(ordinal + 2, 'rea_verify_evidence', {'path': case['path']})
                    wanted = {'content': [{'type': 'text', 'text': bytes.fromhex(expected['text_hex']).decode()}],
                              'isError': not expected['ok']}
                    current_resources = resources(session.process.pid)
                    if resource_baseline is None:
                        resource_baseline = current_resources
                    row = dict(label=case['label'], ordinal=ordinal, group=group['name'], roots=group['roots'],
                               path=case['path'], original=expected, actual=response, resources=current_resources,
                               passed=response.get('result') == wanted and 'error' not in response
                               and current_resources == resource_baseline and not current_resources['children'])
                    report['cases'].append(row)
                    save()
                    require(row['passed'], ('complete original public filesystem result or resource lifetime', row))
                require(session.finish() == 0, 'normal public EOF retirement')
                report['groups'].append(dict(name=group['name'], cases=len(group['cases']),
                                             normal_eof_exit=0, resource_baseline=resource_baseline))
            finally:
                if session is not None:
                    session.close()
            print(compact({'filesystem_group': group['name'], 'cases': len(group['cases']), 'status': 'PASS'}), flush=True)
        after = snapshot(fixtures)
        (out / 'fixtures-after.json').write_text(json.dumps(after, sort_keys=True, indent=2) + '\n')
        require(after == before, 'public verifier changed fixture bytes, paths, modes, or physical identities')
        require(pin(elf) == report['elf'] and pin(executable) == expected_executable
                and pin(session_source) == session_pin and pin(Path(__file__)) == self_pin
                and pin(core_source) == core_source_pin and pin(config_source) == config_source_pin
                and pin(args.core_manifest)['sha256'] == args.core_manifest_sha256
                and pin(fixture_source) == fixture_pin
                and sha(args.oracle_manifest.read_bytes()) == args.oracle_manifest_sha256
                and all(pin(ROOT / name) == expected for name, expected in source_pins.items()),
                'source or executable changed during actual filesystem qualification')
        reachable = sum(len(group['cases']) for group in groups
                        if all(root.startswith('/') for root in group['roots']))
        require(len(report['cases']) == reachable and len(report['file_core_cases']) == len(requests)
                and len(report['groups']) + len(report['configuration_refusals']) == len(groups),
                'complete public filesystem case and root-list extent')
        report.update(status='PASS', case_count=len(requests), group_count=len(groups),
                      public_case_count=len(report['cases']), file_core_case_count=len(report['file_core_cases']),
                      configuration_refusal_groups=len(report['configuration_refusals']),
                      exact_original_response_bytes_equal=True, descriptors_and_threads_stable=True,
                      child_processes_retired_after_every_public_response=True,
                      fixture_bytes_modes_and_identities_unchanged=True, normal_eof_exit=0,
                      source_and_executable_bookends_equal=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        save()
    print(compact({key: report[key] for key in ('status', 'case_count', 'group_count', 'seconds')}), flush=True)


if __name__ == '__main__':
    main()
