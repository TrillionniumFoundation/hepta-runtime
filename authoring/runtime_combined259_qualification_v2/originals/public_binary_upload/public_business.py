#!/usr/bin/env python3
"""Actual public upload requests versus the complete unchanged original helper.

The local-command fixture executes the real bootstrap/helper through a shell.
Only --transport loopback qualifies real OpenSSH.  The old typed/planner leaves
retain their separate complete original Rust qualifications; this gate checks
their public composition and the complete original Python filesystem behavior.
"""
import argparse
import ast
import base64
import copy
import fcntl
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from qualify_body import scenarios

HASH = lambda raw: hashlib.sha256(raw).hexdigest()
PIN = lambda path: dict(bytes=Path(path).stat().st_size, sha256=HASH(Path(path).read_bytes()))
COMPACT = lambda value: json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def require(value, message):
    if not value:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['source', 'manifest', 'original', 'reference-python', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--modules', type=Path,
                        help='Explicit relocated copies of the exact two originally pinned composition modules')
    parser.add_argument('--transport', choices=['local-command', 'loopback'], required=True)
    args = parser.parse_args()
    root = args.source.resolve(strict=True)
    manifest = args.manifest.resolve(strict=True)
    md = json.loads(manifest.read_bytes())
    require(md['status'] == 'PASS' and md['physical_images'] == 145 and md['runtime_hia_images'] == 207
            and len(md['members']) == 141 and md['extra_table'][94] == 'binary_upload_params', 'complete public207 graph')
    require(all(md[name] is False for name in ['private_instance_fixture', 'private_task_pump_fixture',
                'private_task_pump_trace', 'actual_fixture_private_selectors']), 'default public carrier required')
    binary = manifest.parent / md['elf']
    require(PIN(binary) == dict(bytes=md['elf_bytes'], sha256=md['elf_sha256']), 'complete executable identity')
    required = {'mcp': '9549c8370d79ffe28dc53696c915e39c0a9065aa050911403b5231b4c4bb9fcb',
                'read_gateway': '0e720bca0f73b8f45af21d8a3566463d5c9b530fe1368142082f14859de6e247',
                'read_wire': 'fd7afaa324355ee4b2017d57f08ed0c8cc7601a22e731a97970c65299cfe813b',
                'binary_upload_params': '888a89b97a9e0337b31ad6b5cd77b18e601b25dcd086944be095c98c35baedef'}
    for name, expected in required.items():
        require(next(row for row in md['members'] if row['name'] == name)['source_sha256'] == expected,
                'qualified public upload source: ' + name)
    helper = md['public_io_dependencies']['upload']
    require(helper['elf'] == dict(bytes=3731456, sha256='612f00e959cf895b3c1f23f5c2f00870d7e7d67029bc94f7c014acc6b79fc9f2'),
            'target-profile complete upload helper identity')
    original = args.original.resolve(strict=True)
    require(PIN(original / 'binary_file.py') == dict(bytes=12196, sha256='c15e8900b0ab867b221ff08d5a10401c8b656c87676f57b478b9a21219f7fe12'),
            'complete unchanged original upload helper source')
    version = subprocess.run([str(args.reference_python), '-I', '-B', '-c', 'import sys;print(sys.version)'],
                             capture_output=True, check=True, timeout=30).stdout
    require(version.startswith(b'3.14.4 '), 'exact original target language version')
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    spec = importlib.util.spec_from_file_location('upload_public_capture', root / 'tests/hia_native/runtime_mcp_public_capture.py')
    capture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(capture)
    started = time.monotonic()
    cases, processes, originals, active = [], [], [], []
    server = None
    report = dict(schema='hepta.runtime.public-binary-upload.business.v1', status='RUNNING', manifest=PIN(manifest),
        elf=PIN(binary), source_binding=md['source_binding']['manifest_sha256'], transport=args.transport,
        reference_python=version.decode(), original_sources={name: PIN(original / name) for name in ['binary_file.py', 'file_metadata.py', 'binary.rs']},
        capture_source=PIN(root / 'tests/hia_native/runtime_mcp_public_capture.py'),
        actual_default_entrypoint=True, original_full_runtime_rerun=False, complete_original_helper_processes=True,
        original_rust_prelude_source_retained=True, native_python_or_libc_required=False,
        actual_network_ssh=args.transport == 'loopback', public_route_qualified=False,
        whole_runtime_replaced=False, old_path_removed=False, cases=cases, processes=processes, original_processes=originals)

    def save():
        report.update(elapsed_seconds=time.monotonic() - started, cases_count=len(cases))
        (out / 'EVIDENCE.json').write_text(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + '\n')

    def record(label, **details):
        cases.append(dict(name=label, passed=True, **details))
        save()
        print('PUBLIC_UPLOAD_CASE', label, 'PASS', flush=True)

    try:
        files = out / 'files'
        files.mkdir()
        state = out / 'state'
        bindir = out / 'bin'
        bindir.mkdir()
        config = out / 'config.json'
        config.write_text(COMPACT(dict(state_dir=str(state), controller_workspace_roots=[str(out)], hosts={
            'writer': dict(ssh_target='local-native', remote_state_dir=str(out / 'remote'), execution_mode='operator',
                           allow_write=True, allowed_read_path_prefixes=[str(files)], allowed_write_path_prefixes=[str(files)]),
            'isolated': dict(ssh_target='local-isolated', remote_state_dir=str(out / 'isolated'), execution_mode='isolated',
                             allowed_read_path_prefixes=[], allowed_write_path_prefixes=[])})) + '\n')
        argv_file = out / 'ssh-arguments.jsonl'
        if args.transport == 'loopback':
            fixture = root / 'tests/hia_native/test_native_read_bootstrap.py'
            text = fixture.read_text()
            node = next(node for node in ast.parse(text).body if isinstance(node, ast.ClassDef) and node.name == 'LoopbackSSH')
            code = ast.get_source_segment(text, node)
            namespace = dict(globals())
            exec(compile(code, str(fixture), 'exec'), namespace)
            server = namespace['LoopbackSSH'](out)
            client = out / 'ssh-client-config'
            client.write_text('\n'.join(['Host local-native', ' HostName 127.0.0.1', ' Port ' + str(server.port),
                ' User ' + server.user, ' IdentityFile ' + str(server.root / 'client'), ' IdentitiesOnly yes',
                ' UserKnownHostsFile ' + str(server.known_hosts), ' GlobalKnownHostsFile /dev/null',
                ' StrictHostKeyChecking yes', ' BatchMode yes', ' LogLevel ERROR', '']))
            tail = 'os.execv(' + repr(server.ssh) + ',[' + repr(server.ssh) + ',"-F",' + repr(str(client)) + ',*args])\n'
            report.update(ssh_fixture_source=PIN(fixture), complete_ssh_fixture_class_sha256=HASH(code.encode()))
        else:
            tail = 'os.execv("/bin/sh",["sh","-c",args[-1]])\n'
        shim = bindir / 'ssh'
        shim.write_text('#!/usr/bin/python3 -I\nimport os,sys,json\nargs=sys.argv[1:]\n'
            + 'fd=os.open(' + repr(str(argv_file)) + ',os.O_WRONLY|os.O_APPEND|os.O_CREAT,0o600)\n'
            + 'os.write(fd,(json.dumps(args,ensure_ascii=False)+"\\n").encode());os.close(fd)\n' + tail)
        shim.chmod(0o700)
        capture.ENVIRONMENT = dict(PATH=str(bindir) + ':/usr/bin:/bin', HOME=str(out), LC_ALL='C')
        client = capture.Public(out / 'process', binary, out, config)
        active.append(client)
        identity = 0

        def exchange(value):
            response = json.loads(client.exchange(COMPACT(value).encode() + b'\n')[0])
            require(response.get('id') == value['id'], 'public response ID')
            return response

        def invoke(arguments, *, tool='binary_upload', modern=False):
            nonlocal identity
            identity += 1
            params = dict(name=tool, arguments=arguments)
            if modern:
                params['_meta'] = {'io.modelcontextprotocol/protocolVersion': '2026-07-28',
                                   'io.modelcontextprotocol/clientCapabilities': {}}
            return exchange(dict(jsonrpc='2.0', id=identity, method='tools/call', params=params))

        def result(reply, error=False, modern=False):
            value = reply.get('result')
            require(isinstance(value, dict) and value.get('isError') is error, reply)
            require(len(value.get('content', [])) == 1 and value['content'][0].get('type') == 'text', reply)
            require((value.get('resultType') == 'complete') if modern else ('resultType' not in value), 'complete original SDK result profile')
            return value['content'][0]['text']

        def events():
            path = state / 'audit/events.jsonl'
            return [json.loads(line) for line in path.read_bytes().splitlines()] if path.exists() else []

        def ssh_rows():
            return [json.loads(line) for line in argv_file.read_bytes().splitlines()] if argv_file.exists() else []

        def audit_after(before, path, action):
            rows = events()
            require(len(rows) == before + 1, ('audit count', before, len(rows)))
            row = rows[-1]
            require(set(row) == {'action', 'at_unix_ms', 'host', 'outcome', 'subject'} and
                    row['action'] == 'native_binary_write' and row['host'] == 'writer' and row['subject'] == str(path)
                    and row['outcome'] == dict(op=action) and type(row['at_unix_ms']) is int,
                    ('complete original audit event', row))

        def original_call(folder, query, label):
            packet = json.dumps(dict(query, root=str(files), path=str(folder / query.get('name', 'target'))), ensure_ascii=True).encode() + b'\n'
            prefix = folder.parent / (folder.name + '-' + label)
            before = time.monotonic()
            process = subprocess.run([str(args.reference_python), '-I', '-B', str(original / 'binary_file.py')],
                                     input=packet, capture_output=True, timeout=60)
            for suffix, data in [('input.json', packet), ('stdout', process.stdout), ('stderr', process.stderr)]:
                prefix.with_suffix('.' + suffix).write_bytes(data)
            originals.append(dict(label=str(prefix.relative_to(out)), returncode=process.returncode,
                elapsed_seconds=time.monotonic() - before, timeout_seconds=60,
                input=PIN(prefix.with_suffix('.input.json')), stdout=PIN(prefix.with_suffix('.stdout')),
                stderr=PIN(prefix.with_suffix('.stderr'))))
            require(process.returncode in (0, 1), ('original process exit', process))
            return process

        def fingerprint(folder, name, label):
            process = original_call(folder, dict(op='info', name=name), label)
            require(process.returncode == 0 and not process.stderr, ('original fingerprint', label, process.stderr))
            return json.loads(process.stdout)

        def substitute(value, current):
            if isinstance(value, dict):
                return {key: substitute(child, current) for key, child in value.items()}
            if isinstance(value, list):
                return [substitute(child, current) for child in value]
            return current if value == '@CURRENT' else value

        def prepare(folder, case):
            folder.mkdir()
            name, upload = case['name'], case['upload']
            target = folder / name
            if 'target' in case:
                target.write_bytes(case['target'])
                target.chmod(case.get('target_mode', 0o600))
            if case.get('target_kind') == 'directory':
                target.mkdir()
            current = fingerprint(folder, name, 'initial-fingerprint')['version'] if 'target' in case else None
            prepared = substitute(case, current)
            stage = folder / ('.hepta-upload-' + HASH((name + '\0' + upload).encode()))
            metadata = folder / (stage.name + '.json')
            if 'stage' in case:
                stage.write_bytes(case['stage'])
                stage.chmod(0o600)
            kind = case.get('stage_kind')
            if kind == 'directory': stage.mkdir()
            if kind == 'symlink': stage.symlink_to('unrelated')
            if kind == 'fifo': os.mkfifo(stage, 0o600)
            if 'receipt' in case or 'raw_receipt' in case:
                data = case.get('raw_receipt')
                if data is None: data = json.dumps(prepared['receipt'], ensure_ascii=True, sort_keys=True).encode()
                kind = case.get('metadata_kind')
                if kind == 'directory': metadata.mkdir()
                elif kind == 'symlink':
                    (folder / 'linked-metadata').write_bytes(data)
                    metadata.symlink_to('linked-metadata')
                elif kind == 'fifo': os.mkfifo(metadata, 0o600)
                elif kind == 'socket': os.mknod(metadata, stat.S_IFSOCK | 0o600)
                else:
                    metadata.write_bytes(data)
                    metadata.chmod(0o644 if kind == 'mode' else 0o600)
                    if kind == 'hardlink': os.link(metadata, folder / 'hardlink-metadata')
            return prepared, current

        def prelude(case):
            # Exact first-order predicates from the retained original upload()
            # function. This is a test expectation, never a transport decision.
            identity = case['upload'].encode()
            if not 8 <= len(identity) <= 96 or any(byte not in b'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-' for byte in identity):
                return 'invalid upload identity'
            if case['action'] == 1:
                if case['prior'] is None or case['data'] is None or len(case['data'].encode()) > 1398104:
                    return 'chunk requires expected version and bounded base64 data'
            if case['action'] == 2:
                sha = case.get('sha')
                if case.get('size') is None or sha is None or len(sha.encode()) != 64 or any(byte not in b'0123456789abcdefABCDEF' for byte in sha.encode()):
                    return 'commit requires total size and SHA256'
            return None

        identity += 1
        initialized = exchange(dict(jsonrpc='2.0', id=identity, method='initialize', params=dict(
            protocolVersion='2025-06-18', capabilities={}, clientInfo=dict(name='native-upload-gate', version='1'))))
        require(initialized.get('result', {}).get('protocolVersion') == '2025-06-18', initialized)
        client.exchange(COMPACT(dict(jsonrpc='2.0', method='notifications/initialized')).encode() + b'\n', 0)
        identity += 1
        catalog = exchange(dict(jsonrpc='2.0', id=identity, method='tools/list'))
        names = [tool['name'] for tool in catalog['result']['tools']]
        require(len(names) == 113 and 'binary_upload' in names and 'binary_write' in names, 'complete original configured catalog')
        record('configured-catalog', tools=len(names))
        for index, case in enumerate(scenarios()):
            label = case['label']
            folder = files / label
            folder.mkdir()
            native, reference = folder / 'native', folder / 'reference'
            nq, ni = prepare(native, case)
            rq, ri = prepare(reference, case)
            action = {1: 'upload_chunk', 2: 'upload_commit', 3: 'upload_abort'}[case['action']]
            parameters = dict(host='writer', path=str(native / case['name']), action=action[7:], upload_id=case['upload'],
                expected_version=nq['prior'], data_base64=nq['data'], offset=nq['offset'], size=nq.get('size'), sha256=nq.get('sha'))
            early = prelude(nq)
            query = dict(op=action, name=case['name'], upload_id=case['upload'], expected_version=rq['prior'],
                         data_base64=rq['data'], offset=rq['offset'], size=rq.get('size'), sha256=rq.get('sha'))
            ref = None if early else original_call(reference, query, 'main')
            before, count = len(events()), len(ssh_rows())
            modern = bool(index & 1)
            reply = invoke(parameters, modern=modern)
            mapping = {} if ri is None else {ri: ni}
            if early:
                require(result(reply, True, modern) == early, ('complete original Rust prelude error', label, reply, early))
                require(len(events()) == before and len(ssh_rows()) == count, 'prelude refusal reached audit or SSH')
            else:
                audit_after(before, native / case['name'], action)
                require(len(ssh_rows()) == count + 1, 'exactly one actual SSH attempt')
                if ref.returncode:
                    require(not ref.stdout and ref.stderr.endswith(b'\n'), 'original failed helper streams')
                    expected = 'remote helper on local-native failed with 1\nstdout:\n\nstderr:\n' + ref.stderr.decode().rstrip()
                    require(result(reply, True, modern) == expected, ('complete original remote error', label, reply, expected))
                else:
                    require(not ref.stderr, 'successful original helper stderr')
                    expected = json.loads(ref.stdout)
                    if expected.get('committed'):
                        rf = fingerprint(reference, case['name'], 'final-fingerprint')
                        nf = fingerprint(native, case['name'], 'final-fingerprint')
                        actual = json.loads(result(reply, False, modern))
                        for key in ['size', 'sha256', 'mode', 'version']:
                            require(expected[key] == rf[key] and actual[key] == nf[key], ('actual inode fingerprint', label, key))
                        mapping[rf['version']] = nf['version']
                        expected = dict(expected, version=nf['version'])
                    require(result(reply, False, modern) == COMPACT(expected), ('complete original public JSON', label, reply, expected))
            left, right = {path.name: path for path in reference.iterdir()}, {path.name: path for path in native.iterdir()}
            require(left.keys() == right.keys(), ('complete durable directory set', label, left.keys(), right.keys()))
            durable = []
            for name, lp in sorted(left.items()):
                rp = right[name]
                ls, rs = lp.lstat(), rp.lstat()
                require(stat.S_IFMT(ls.st_mode) == stat.S_IFMT(rs.st_mode) and stat.S_IMODE(ls.st_mode) == stat.S_IMODE(rs.st_mode)
                        and ls.st_nlink == rs.st_nlink, ('complete inode kind/mode/link', label, name))
                if stat.S_ISREG(ls.st_mode):
                    expected, actual = lp.read_bytes(), rp.read_bytes()
                    replacements = []
                    if name.endswith('.json'):
                        for prior, current in mapping.items():
                            old, new = json.dumps(prior).encode(), json.dumps(current).encode()
                            count = expected.count(old)
                            if count:
                                expected = expected.replace(old, new)
                                replacements.append(dict(original=prior, native=current, count=count))
                    require(actual == expected, ('complete durable file bytes', label, name))
                    durable.append(dict(name=name, original=PIN(lp), native=PIN(rp), observed_version_substitutions=replacements))
                elif stat.S_ISLNK(ls.st_mode):
                    require(os.readlink(lp) == os.readlink(rp), 'symlink target')
            record(label, original_return=None if early else ref.returncode, original_rust_prelude_error=early,
                   modern_sdk_profile=modern, full_durable_files=durable, independently_observed_versions=mapping)

        # Parameter errors are compared with the installed, separately original-
        # Rust-qualified leaf as a composition oracle, not presented as a Rust rerun.
        sys.path.insert(0, str(root / 'scripts'))
        from hia_native_loader import NativeModule
        typed_row = next(row for row in md['members'] if row['name'] == 'binary_upload_params')
        value_row = next(row for row in md['members'] if row['name'] == 'wide_value')
        baseline = dict(host='writer', path=str(files / 'typed.bin'), action='abort', upload_id='upload63a')
        invalid = []
        for key in baseline:
            row = dict(baseline)
            del row[key]
            invalid.append(('missing-' + key, row))
        for key, values in [('host', [None, True, 3]), ('path', [None, [], {}]),
                            ('action', ['CHUNK', '', 1, None]), ('upload_id', [None, 1]),
                            ('offset', [-1, 1.5, '1', True]), ('size', [-1, 1 << 64]),
                            ('sha256', [True]), ('data_base64', [4]), ('expected_version', [{}])]:
            for number, value in enumerate(values):
                invalid.append((key + '-' + str(number), dict(baseline, **{key: value})))
        invalid.append(('unknown-field', dict(baseline, extra=True)))
        def module_path(row):
            path = (args.modules / row['name'] / 'manifest.json') if args.modules else Path(row['manifest'])
            require(PIN(path)['sha256'] == row['manifest_sha256'], 'complete unchanged composition module manifest')
            return path
        with NativeModule(module_path(typed_row), manifest_sha256=typed_row['manifest_sha256']) as leaf, \
             NativeModule(module_path(value_row), manifest_sha256=value_row['manifest_sha256']) as value_owner, \
             gzip.open(out / 'typed-composition-frames.bin.gz', 'wb') as frames:
            for label, arguments in invalid:
                encoded = COMPACT(arguments).encode()
                value_request = b'HJSVS002' + struct.pack('<2Q', 1, len(encoded)) + encoded
                value_code, value_output, value_workspace = value_owner.invoke_raw(
                    value_request, output_capacity=16384, workspace_capacity=1048576)
                require(value_code == 32 and value_output[:8] == b'HJSVR002'
                        and struct.unpack_from('<Q', value_output, 8)[0] == 0,
                        ('qualified original Value conversion', label))
                extent = struct.unpack_from('<Q', value_output, 16)[0]
                encoded = value_output[32:32 + extent]
                request = b'HBPRQ001' + struct.pack('<2Q', len(encoded), 4) + encoded
                code, output, workspace = leaf.invoke_raw(request, output_capacity=16384, workspace_capacity=1048576)
                for return_code, inputs, frame_result, work in [(value_code, value_request, value_output, value_workspace),
                                                         (code, request, output, workspace)]:
                    frames.write(struct.pack('<4Q', return_code, len(inputs), len(frame_result), len(work)))
                    frames.write(inputs)
                    frames.write(frame_result)
                    frames.write(work)
                require(code == 256 and struct.unpack_from('<Q', output, 8)[0] == 1, ('qualified leaf typed rejection', label))
                size = struct.unpack_from('<Q', output, 72)[0]
                wanted = 'failed to deserialize parameters: ' + output[256:256 + size].decode()
                before, count = len(events()), len(ssh_rows())
                answer = invoke(arguments)
                require(answer.get('error', {}).get('code') == -32602 and answer['error']['message'] == wanted,
                        ('complete installed typed result routing', label, answer, wanted))
                require(len(events()) == before and len(ssh_rows()) == count, 'typed refusal reached audit/SSH')
                record('typed-' + label, exact_qualified_leaf_error=wanted, original_value_canonicalization_applied=True)

        for label, change in [('isolated-host', dict(host='isolated')),
                               ('unknown-host', dict(host='absent-host')),
                               ('outside-root', dict(path=str(out / 'outside.bin')))]:
            before, count = len(events()), len(ssh_rows())
            text = result(invoke(dict(baseline, **change)), True)
            require(text and len(events()) == before and len(ssh_rows()) == count, 'configuration refusal reached audit/SSH')
            record(label, error=text)
        audit = state / 'audit/events.jsonl'
        alias = out / 'audit-alias'
        os.link(audit, alias)
        before, count = audit.read_bytes(), len(ssh_rows())
        blocked = dict(baseline, path=str(files / 'audit-blocked'), upload_id='auditblock63')
        text = result(invoke(blocked), True)
        require(audit.read_bytes() == before and len(ssh_rows()) == count, 'failed audit allowed remote upload')
        record('warm-audit-hardlink-failure-blocks-SSH', error=text)
        alias.unlink()
        require(result(invoke(blocked)) == '{"aborted":true}', 'audit recovery upload abort')
        record('audit-recovery')
        fixed = ['-T', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8', '-o', 'StrictHostKeyChecking=yes', '-o', 'ForwardAgent=no']
        rows = ssh_rows()
        require(all(len(row) == 11 and row[:9] == fixed and row[9] == 'local-native' and row[10] for row in rows),
                'original complete SSH argv')
        for name in ['controller.owner.lock', 'controller.lock']:
            fd = os.open(state / name, os.O_RDWR | os.O_CLOEXEC)
            try:
                try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError: pass
                else: raise AssertionError('installed lock released before EOF')
            finally: os.close(fd)
        processes.append(client.close())
        for name in ['controller.owner.lock', 'controller.lock']:
            fd = os.open(state / name, os.O_RDWR | os.O_CLOEXEC)
            try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally: os.close(fd)
        record('normal-EOF-and-installed-lock-release', locks=2)
        require(report['manifest'] == PIN(manifest) and report['elf'] == PIN(binary), 'actual product changed during qualification')
        report.update(status='PASS', actual_ssh_invocations=len(rows), audit_events=len(events()),
                      actual_original_helper_comparisons=sum(row.get('original_return') is not None for row in cases),
                      full_network_route_qualified=args.transport == 'loopback', original_typed_leaf_composition_checks=len(invalid))
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), current_case=locals().get('label'))
        traceback.print_exc()
    finally:
        for client in active:
            if not client.closed:
                processes.append(client.close(failed=report['status'] != 'PASS'))
        if server is not None:
            server.log.flush()
            (out / 'sshd-session.log').write_bytes((server.root / 'sshd.log').read_bytes())
            server.close()
        for name in ['public_business.py', 'qualify_body.py', 'body_pump_loader.py', 'parent_pump_loader.py',
                     'metadata_pump_loader.py', 'graph_pump_loader.py']:
            (out / name).write_bytes((HERE / name).read_bytes())
        save()
    print(json.dumps({key: value for key, value in report.items() if key not in ['cases', 'processes', 'original_processes']}, sort_keys=True), flush=True)
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
