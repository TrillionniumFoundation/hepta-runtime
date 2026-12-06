#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify both direct legacy read routes through the real public ELF and SSH.

The fixed original Rust read_job/SSH oracle first supplies its actual command
and stdin. That command runs against this gate's own read-only fixture, and its
real output returns through the same original Rust decoder. The public result
then compares with the original completion/audit/pretty-print owner. No command
is supplied to the public tool, and no transport, clock or configuration owner
is replaced in the product.
"""
import argparse
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_observation_public import Guard, pin, write, load

T = 'tests/hia_native/public_process_observation/'
ENC = lambda value: json.dumps(value, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'build', 'hepta', 'installed-config', 'controller-manifest',
                 'original-read', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--system-fixture', type=Path)
    parser.add_argument('--routes', choices=('both', 'python', 'system'), default='both')
    args = parser.parse_args()
    assert args.routes == 'python' or args.system_fixture is not None
    for name in vars(args):
        if name not in ('output', 'routes') and getattr(args, name) is not None:
            setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    args.output.mkdir(mode=0o700)
    guard, sessions, closed = Guard(), [], set()
    started = time.monotonic()
    report = dict(schema='hepta.runtime.observation-public-legacy-read.v2', status='FAIL', cases=[],
        actual_public_elf_executed=False, actual_ssh_qualified=False,
        public_direct_system_read_qualified=False, public_direct_python_read_qualified=False,
        legacy_status_qualified=False, pool_qualified=False, whole_runtime_qualified=False,
        original_jobctl_rebuilt=False, old_stack_removal_qualified=False,
        controller_records_are_private_fixtures=True, requested_routes=args.routes,
        remote_python_identity_attested=False)
    completion_inputs = None
    sequence = 1
    audit_observations = {}
    system_fixture = None
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        for name in ('LD_PRELOAD', 'LD_AUDIT', 'LD_LIBRARY_PATH'):
            assert not os.environ.get(name), name
        guard.capture(Path(sys.executable).resolve(strict=True))
        guard.capture(Path(__file__))
        guard.capture(args.runtime / (T + 'build_observation_public.py'))
        assert guard.capture(Path(__file__)) == guard.capture(args.runtime / (T + Path(__file__).name))
        construction = json.loads(guard.capture(args.build / 'RESULT.json'))
        assert construction['schema'] == 'hepta.runtime.observation-public-construction.v4'
        assert construction['status'] == 'PASS' and construction['all_inputs_terminal_reread']
        for name, expected in construction['qualification_inputs'].items():
            guard.capture(Path(name), expected)
        binary = Path(construction['binary'])
        guard.capture(binary, construction['binary_identity'])
        common = load(args.runtime / (T + 'qualify_observation_public_installed.py'),
                      'public_legacy_existing_installed_functions', guard)
        transport, report['transport'] = common.transport_module(
            args.runtime / 'tests/hia_native/runtime_mcp_public_capture.py', args.output, guard)
        cases = load(args.runtime / 'tests/hia_native/public_registry_cases.py', 'public_legacy_cases', guard)
        installed = json.loads(guard.capture(args.installed_config))
        host_original = installed['hosts']['public_native']
        assert host_original['ssh_target'] == 'localhost' and host_original['execution_mode'] == 'operator'
        manifest_raw = guard.capture(args.controller_manifest)
        manifest_sha = pin(manifest_raw)['sha256']
        manifest = json.loads(manifest_raw)
        assert manifest['schema'] == 'hepta.hia.mcp.controller.v26'
        assert len(manifest['files']) == 19
        role_root = args.controller_manifest.parent
        for name, expected in manifest['files'].items():
            assert Path(name).name == name and name not in ('.', '..')
            assert pin(guard.capture(role_root / name))['sha256'] == expected
        for role in host_original['native_jobs'].values():
            path = Path(role['executable'])
            assert path.parent == role_root and role['sha256'] == manifest['files'][path.name]
            assert pin(guard.capture(path))['sha256'] == role['sha256']
        for path in ('/usr/bin/ssh', '/usr/bin/python3'):
            guard.capture(Path(path).resolve(strict=True))
        if args.routes != 'python':
            for path in ('/usr/bin/sudo', '/usr/local/libexec/hepta-runtime-jobctl'):
                guard.capture(Path(path).resolve(strict=True))
            fixture_support = load(args.runtime / (T + 'system_jobctl_fixture_support.py'),
                                   'public_legacy_system_fixture_support', guard)
            system_fixture = fixture_support.SystemFixture(args.system_fixture, args.output, guard)
            system_job = system_fixture.job_id
        original_report = json.loads(guard.capture(args.original_read / 'RESULT.json'))
        assert original_report['status'] == 'PASS' and original_report['all_inputs_terminal_reread']
        assert original_report['original']['complete_read_job_and_SSH_methods_executed']
        for name, expected in original_report['qualification_inputs'].items():
            guard.capture(Path(name), expected)
        original_binary = Path(original_report['original']['binary']['path'])
        guard.capture(original_binary, original_report['original']['binary'])
        report['original_read_construction'] = pin(guard.capture(args.original_read / 'RESULT.json'))
        for name in ('qualify_observation_finish.py', 'finish_support.py', 'qualify_helper_process.py',
                     'qualify_completion.py', 'qualify_binding.py'):
            guard.capture(args.runtime / (T + name))
        for name in ('authoring/public_process_v1/author_helper_process.py',
                     'authoring/public_publication_v1/source_support.py'):
            guard.capture(args.runtime / name)
        guard.capture(args.runtime / (T + 'qualify_observation_finish.py'), common.FINISH_QUALIFIER)
        finish = load(args.runtime / (T + 'qualify_observation_finish.py'),
                      'public_legacy_original_completion', guard)
        completion_root = args.output / 'completion-oracle'
        completion_root.mkdir()
        completion_binary, _, completion_inputs, report['completion_oracle'] = finish.oracle(
            SimpleNamespace(runtime=args.runtime, output=completion_root), guard)
        guard.capture(completion_binary)
        fixture_raw = guard.capture(args.hepta / 'tools/qualify_hia_job_observation.py', common.READ_QUALIFIER)
        fixture, report['fixture_source'] = common.original_functions(
            fixture_raw, ('fixture', 'write_bytes', 'write_json', 'constant'), args.output, guard)
        fixture['output'] = args.output

        def evidence(name, data):
            path = args.output / name
            with path.open('xb') as stream:
                stream.write(data)
            guard.capture(path)
            return dict(path=str(path), **pin(data))

        def rust(label, row):
            body = ENC(row) + b'\nnull\n'
            result = subprocess.run([str(original_binary)], input=body, capture_output=True,
                                    timeout=30, cwd=args.output)
            evidence(label + '.rust.stdin', body)
            evidence(label + '.rust.stdout', result.stdout)
            evidence(label + '.rust.stderr', result.stderr)
            assert result.returncode == 0 and not result.stderr, (label, result.returncode, result.stderr)
            answer, = [json.loads(line) for line in result.stdout.splitlines()]
            assert answer['clock_calls'] == 1
            return answer

        def reference(label, route, record, params):
            row = dict(route=route, host='public_legacy', target='localhost', job=record['id'],
                       root=str(Path(record['remote_job_dir']).parent.parent),
                       dir=record['remote_job_dir'], digest=record['request_digest'], unit=record['unit'],
                       mode=record['execution_mode'], stdout=params.get('stdout_offset'),
                       stderr=params.get('stderr_offset'), limit=params.get('limit'),
                       seconds=0, nanos=0, wait_status=0, output=list(b'{}'), error=[])
            before = rust(label + '-command', row)
            event, = before['events']
            assert event['target'] == 'localhost'
            assert event['deadline'] == str((20 if route == 4 else 15) * 1_000_000_000)
            argv = [bytes(value) for value in event['argv']]
            assert argv[0] == b'ssh' and b'localhost' in argv
            if route == 4:
                assert argv[-1] == b'sudo -n /usr/local/libexec/hepta-runtime-jobctl'
            else:
                # The complete original python_json_command quotes both the
                # interpreter and its code, including the literal python3.
                assert argv[-1].startswith(b"'python3' -c ")
            body = bytes(event['stdin'])
            assert body.endswith(b'\n') is (route == 4)
            timeout = 20 if route == 4 else 15
            tick = time.monotonic()
            actual = subprocess.run(argv, input=body, capture_output=True, timeout=timeout,
                                    cwd=args.output, env=transport.ENVIRONMENT)
            capture = dict(argv=[os.fsdecode(value) for value in argv], stdin=evidence(label + '.ssh.stdin', body),
                           stdout=evidence(label + '.ssh.stdout', actual.stdout),
                           stderr=evidence(label + '.ssh.stderr', actual.stderr),
                           returncode=actual.returncode, timeout_seconds=timeout,
                           elapsed_seconds=time.monotonic()-tick)
            row.update(wait_status=actual.returncode << 8 if actual.returncode >= 0 else -actual.returncode,
                       output=list(actual.stdout), error=list(actual.stderr))
            after = rust(label + '-decode', row)
            assert after['events'] == before['events']
            return after['result'], capture

        def prepare(root, job, query, route):
            state = root / 'controller-state'
            (state / 'jobs').mkdir(parents=True, mode=0o700)
            state.chmod(0o700)
            config = copy.deepcopy(installed)
            host = copy.deepcopy(host_original)
            host['native_jobs'] = None
            host['execution_mode'] = 'isolated' if route == 4 else 'operator'
            host['remote_state_dir'] = str(job.parent.parent)
            for field, extra in (
                ('allowed_cwd_prefixes', [str(root)]),
                ('allowed_read_path_prefixes', [str(root), str(role_root), '/usr/bin', '/bin']),
                ('allowed_write_path_prefixes', [str(root)]),
            ):
                old = host.get(field, [])
                host[field] = list(dict.fromkeys([*old, *extra]))
                assert all(value in host[field] for value in old)
            assert config['hosts']['public_native'] == host_original
            config['hosts']['public_legacy'] = host
            config['state_dir'] = str(state)
            config['controller_workspace_roots'] = list(dict.fromkeys([
                *config.get('controller_workspace_roots', []), str(root)]))
            config_path = root / 'runtime-config.json'
            fixture['write_bytes'](config_path, ENC(config))
            guard.capture(config_path)
            record = dict(execution_mode=host['execution_mode'], system_jobctl=route == 4,
                id=query['job_id'], host='public_legacy', ssh_target='localhost', unit=query['unit'],
                remote_job_dir=query['job_dir'], executable='/usr/bin/true', args=[], cwd=None,
                env_keys=[], created_unix_ms=1796400000000, idempotency_key='hia-agent-' + 'd' * 64,
                request_fingerprint=int(query['request_digest'][:16], 16),
                request_digest=query['request_digest'], launch_state='launched', launch_error=None)
            record_path = state / 'jobs' / (query['job_id'] + '.json')
            fixture['write_bytes'](record_path, ENC(record))
            guard.capture(record_path)
            for path in sorted(job.iterdir()):
                guard.capture(path)
            session = transport.Public(root / 'public', binary, root, config_path,
                controller_manifest=args.controller_manifest, controller_sha256=manifest_sha)
            sessions.append(session)
            initialized = json.loads(session.exchange(cases.initialize('2025-06-18') + b'\n')[0])
            assert initialized['id'] == 0 and 'result' in initialized, initialized
            session.exchange(ENC(dict(jsonrpc='2.0', method='notifications/initialized')) + b'\n', expected=0)
            report['actual_public_elf_executed'] = True
            return session, state, record

        def close(session):
            result = session.close()
            closed.add(session)
            assert result['exit_code'] == 0 and not result['unconsumed_stdout_bytes']
            recheck_audits()

        def audit_bytes(path):
            if not os.path.lexists(path):
                return None
            assert path.is_file() and not path.is_symlink(), ('audit type changed', str(path))
            before = path.lstat()
            raw = path.read_bytes()
            after = path.lstat()
            stamp = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size,
                               s.st_mtime_ns, s.st_ctime_ns)
            assert stamp(before) == stamp(after) and len(raw) == after.st_size
            return raw

        def recheck_audits():
            for name, expected in audit_observations.items():
                if expected is None:
                    assert not os.path.lexists(name), ('late completion audit', name)
                else:
                    guard.capture(Path(name), expected)

        def compare(label, session, state, record, route, options, expected_count, expect_error=False):
            nonlocal sequence
            expected, physical = reference(label, route, record, options)
            assert expected['status'] == int(expect_error), (label, expected)
            payload = bytes(expected['payload']).decode()
            audit = state / 'audit/events.jsonl'
            before = audit_bytes(audit)
            if str(audit) in audit_observations:
                assert (None if before is None else pin(before)) == audit_observations[str(audit)]
            params = dict(host='public_legacy', job_id=record['id'], **options)
            raw = session.exchange(cases.tool('process_read', ENC(params), ident=sequence) + b'\n')[0]
            value = json.loads(raw)
            assert value['id'] == sequence and 'error' not in value, value
            sequence += 1
            actual = value['result']
            assert actual.get('isError', False) is expect_error, (label, actual, expected)
            content = actual['content']
            assert len(content) == 1 and content[0]['type'] == 'text', value
            text = content[0]['text']
            facts = dict(case=label, route=route, passed=True, public_response=pin(raw),
                         original_result=expected, actual_original_ssh=physical)
            if expect_error:
                assert text == payload, (label, text, payload)
                after = audit_bytes(audit)
                assert after == before, (label, 'completion audit added after transport failure')
                audit_observations[str(audit)] = None if after is None else pin(after)
                facts['completion_audit_not_started'] = True
            else:
                observed = json.loads(payload)
                assert json.loads(text) == dict(observed, audit_recorded=True), (label, text, observed)
                audit_raw = audit_bytes(audit)
                assert audit_raw is not None and audit_raw.startswith(before or b'')
                audit_observations[str(audit)] = pin(audit_raw)
                evidence(label + '.audit.jsonl', audit_raw)
                lines = audit_raw.splitlines(keepends=True)
                assert len(lines) == expected_count and all(line.endswith(b'\n') for line in lines)
                event = json.loads(lines[-1])
                assert type(event['at_unix_ms']) is int
                row = dict(raw=payload, recorded=True, tool=1, time=event['at_unix_ms'],
                           requested_host='public_legacy', requested_id=record['id'],
                           stored_host=record['host'], stored_id=record['id'])
                want, = finish.rust(completion_binary, [row], args.output, label + '-completion', guard)
                assert lines[-1] == want['event'].encode(), (label, event, want)
                assert text == want['pretty'], (label, text, want['pretty'])
                facts.update(full_original_pretty_equal=True, full_original_event_equal=True,
                             durable_audit=pin(audit_raw), pretty=pin(text.encode()))
            report['cases'].append(facts)
            print('PUBLIC_LEGACY_READ_PASS', label, flush=True)

        options = (('default', {}), ('pagination', dict(stdout_offset=31, stderr_offset=2, limit=79)),
                   ('zero', dict(limit=0)), ('large-caller-limit', dict(limit=65536)))
        if args.routes != 'system':
            root, job, query, _ = fixture['fixture']('python-read', stdout=bytes(range(256)) * 160,
                                                   stderr=b'error\n' + '中文😀\u0000'.encode())
            session, state, record = prepare(root, job, query, 5)
            for count, (label, params) in enumerate(options, 1):
                compare('python-' + label, session, state, record, 5, params, count)
            close(session)
            root, job, query, _ = fixture['fixture']('python-binding-error', stdout=b'owned', stderr=b'')
            query = dict(query, unit=query['unit'] + '-wrong')
            session, state, record = prepare(root, job, query, 5)
            compare('python-unit-binding-error', session, state, record, 5, {}, 0, expect_error=True)
            close(session)
            report['public_direct_python_read_qualified'] = True
        if args.routes != 'python':
            for suffix, missing in (('system-read', False), ('system-missing', True)):
                root = args.output / suffix
                job_id = system_job + ('-absent' if missing else '')
                job = root / 'remote/jobs' / job_id
                job.mkdir(parents=True, mode=0o700)
                query = dict(job_id=job_id, job_dir=str(job), unit='hepta-job-' + job_id + '.service',
                             request_digest='a' * 64)
                session, state, record = prepare(root, job, query, 4)
                if missing:
                    compare('system-missing-error', session, state, record, 4, {}, 0, expect_error=True)
                else:
                    for count, (label, params) in enumerate(options, 1):
                        compare('system-' + label, session, state, record, 4, params, count)
                close(session)
            report['public_direct_system_read_qualified'] = True
        completion_inputs.recheck()
        report['completion_original_inputs'] = dict(inputs=completion_inputs.identities(),
            absent_paths=sorted(map(str, completion_inputs.missing)))
        if system_fixture is not None:
            system_fixture.recheck('terminal')
            report['actual_system_fixture'] = system_fixture.receipt
        guard.tree(args.output)
        guard.recheck()
        recheck_audits()
        report.update(status='PASS', actual_ssh_qualified=True, all_captured_inputs_terminal_reread=True,
                      actual_binary=construction['binary_identity'], sessions=[x.receipt for x in sessions],
                      qualification_inputs=guard.items, original_completion_owner_executed=True,
                      complete_original_read_and_ssh_methods_executed=True,
                      audit_files_observed_after_close_and_at_terminal=dict(audit_observations),
                      legacy_endpoint_scope='existing installed system jobctl plus original bound Python code; helper rewrite is not claimed')
    except BaseException:
        report['traceback'] = traceback.format_exc()
        raise
    finally:
        cleanup = []
        for session in sessions:
            if session not in closed:
                try:
                    cleanup.append(session.close(failed=True))
                except BaseException:
                    cleanup.append(dict(error=traceback.format_exc()))
        report.update(failure_cleanup=cleanup, elapsed_seconds=time.monotonic()-started,
                      qualification_inputs=guard.items)
        write(args.output / 'RESULT.json', report)
        print(json.dumps(dict(status=report['status'], cases=len(report['cases']),
                             elapsed_seconds=report['elapsed_seconds'])), flush=True)


if __name__ == '__main__':
    main()
