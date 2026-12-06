#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare the public Python status route with the complete original Rust loop.

The original status_record, SSH, helper acquisition and helper execution bodies
run against the same installed roles or the same explicit initial environment.
The original transport command runs through real SSH; its actual output then
returns through the original status loop. A separate public ELF request must
produce exactly that value/error and the original audit event/pretty JSON.
All fixtures are private to this output. No product endpoint is substituted.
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
                 'original-status', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    for name in vars(args):
        if name != 'output' and getattr(args, name) is not None:
            setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    args.output.mkdir(mode=0o700)
    guard, sessions, closed = Guard(), [], set()
    started = time.monotonic()
    report = dict(schema='hepta.runtime.observation-public-legacy-status.v2', status='FAIL', cases=[],
        actual_public_elf_executed=False, actual_ssh_qualified=False,
        public_direct_python_status_qualified=False, public_direct_system_status_qualified=False,
        installed_helper_path_qualified=False, initial_environment_helper_path_qualified=False,
        pool_qualified=False, whole_runtime_qualified=False, old_stack_removal_qualified=False,
        controller_records_are_private_fixtures=True, remote_python_identity_attested=False)
    completion_inputs = None
    sequence = 1
    audit_observations = {}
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
        original_report = json.loads(guard.capture(args.original_status / 'RESULT.json'))
        assert original_report['status'] == 'PASS' and original_report['all_inputs_terminal_reread']
        assert original_report['original']['complete_original_status_record_executed']
        for name, expected in original_report['qualification_inputs'].items():
            guard.capture(Path(name), expected)
        original_binary = Path(original_report['original']['binary']['path'])
        guard.capture(original_binary, original_report['original']['binary'])
        report['original_status_construction'] = pin(guard.capture(args.original_status / 'RESULT.json'))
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
        status_raw = guard.capture(args.hepta / 'tools/qualify_hia_job_observation_status.py', common.STATUS_QUALIFIER)
        status_scope, report['status_fixture_source'] = common.original_functions(
            status_raw, ('identity', 'fixture', 'terminal'), args.output, guard)
        status_scope.update(write_json=fixture['write_json'], write_bytes=fixture['write_bytes'])
        status_scope['FLAGS'] = ('hia_status_snapshot', 'hia_status_terminal_facts', 'hia_status_terminal_witness',
            'hia_status_native_receipt', 'hia_status_lifecycle_facts', 'hia_status_lifecycle_owner')
        status_scope['current_identity'] = status_scope['identity'](os.getpid())
        status_scope['output'] = args.output
        initial_base = dict(transport.ENVIRONMENT)
        environment_names = ('POLL', 'WITNESS', 'TERMINAL', 'LIFECYCLE')
        helper_path = role_root / 'hia-worker-prepare'
        helper_sha = manifest['files'][helper_path.name]
        helper_environment = dict(initial_base)
        for name in environment_names:
            helper_environment['HIA_LOCAL_MCP_JOB_' + name + '_IMAGE'] = str(helper_path)
            helper_environment['HIA_LOCAL_MCP_JOB_' + name + '_SHA256'] = helper_sha
        assert pin(guard.capture(helper_path))['sha256'] == helper_sha

        def evidence(name, data):
            path = args.output / name
            with path.open('xb') as stream:
                stream.write(data)
            guard.capture(path)
            return dict(path=str(path), **pin(data))

        def rust(label, row, installed_release, environment):
            body = ENC(row) + b'\nnull\n'
            argv = [str(original_binary)]
            if installed_release:
                argv += [str(args.controller_manifest), manifest_sha]
            result = subprocess.run(argv, input=body, capture_output=True, timeout=30,
                                    cwd=args.output, env=environment)
            evidence(label + '.rust.stdin', body)
            evidence(label + '.rust.stdout', result.stdout)
            evidence(label + '.rust.stderr', result.stderr)
            assert result.returncode == 0 and not result.stderr, (label, result.returncode, result.stderr)
            answer, = [json.loads(line) for line in result.stdout.splitlines()]
            assert not any('sleep' in event for event in answer['events']), (label, answer)
            for event in answer['events']:
                if 'filter' in event:
                    assert event['timeout_seconds'] == 5 and event['stderr_present'] is False
                    assert event['capacity'] in (16, 24, 32)
            return answer

        def reference(label, record, installed_release, environment):
            row = dict(route=5, host='public_legacy', target='localhost', job=record['id'],
                       root=str(Path(record['remote_job_dir']).parent.parent),
                       job_dir=record['remote_job_dir'], digest=record['request_digest'], unit=record['unit'],
                       mode=record['execution_mode'], key=record['idempotency_key'], wait=0,
                       samples=[dict(raw='{"state":"succeeded"}', age='0', seconds=0, nanos=0)])
            before = rust(label + '-command', row, installed_release, environment)
            events = [event['transport'] for event in before['events'] if 'transport' in event]
            if not events:
                assert before['samples'] == 0 and before['transport_clocks'] == 0
                assert set(before['public']) == {'error'}
                return before['public'], dict(transport_started=False,
                    original_command_observation=before, initial_environment=environment)
            event, = events
            assert before['samples'] == 1 and before['transport_clocks'] == 1
            assert event['target'] == 'localhost' and event['deadline'] == '10000000000'
            argv = [bytes(value) for value in event['argv']]
            assert argv[0] == b'ssh' and b'localhost' in argv
            assert argv[-1].startswith(b"'python3' -c ")
            body = bytes(event['stdin'])
            assert not body.endswith(b'\n')
            tick = time.monotonic()
            actual = subprocess.run(argv, input=body, capture_output=True, timeout=10,
                                    cwd=args.output, env=environment)
            capture = dict(transport_started=True, argv=[os.fsdecode(value) for value in argv],
                stdin=evidence(label + '.ssh.stdin', body), stdout=evidence(label + '.ssh.stdout', actual.stdout),
                stderr=evidence(label + '.ssh.stderr', actual.stderr), returncode=actual.returncode,
                timeout_seconds=10, elapsed_seconds=time.monotonic()-tick,
                initial_environment=environment, original_command_observation=before)
            row['samples'] = [dict(age='0', seconds=0, nanos=0,
                wait_status=actual.returncode << 8 if actual.returncode >= 0 else -actual.returncode,
                output=list(actual.stdout), error=list(actual.stderr))]
            after = rust(label + '-complete-status', row, installed_release, environment)
            assert [item['transport'] for item in after['events'] if 'transport' in item] == events
            assert after['samples'] == 1 and after['transport_clocks'] == 1
            capture['original_complete_status_observation'] = after
            return after['public'], capture

        def prepare(root, job, query, key, installed_release, environment):
            state = root / 'controller-state'
            (state / 'jobs').mkdir(parents=True, mode=0o700)
            state.chmod(0o700)
            config = copy.deepcopy(installed)
            host = copy.deepcopy(host_original)
            host['native_jobs'] = None
            host['execution_mode'] = 'operator'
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
            record = dict(execution_mode=host['execution_mode'], system_jobctl=False,
                id=query['job_id'], host='public_legacy', ssh_target='localhost', unit=query['unit'],
                remote_job_dir=query['job_dir'], executable='/usr/bin/true', args=[], cwd=None,
                env_keys=[], created_unix_ms=1796400000000, idempotency_key=key,
                request_fingerprint=int(query['request_digest'][:16], 16),
                request_digest=query['request_digest'], launch_state='launched', launch_error=None)
            record_path = state / 'jobs' / (query['job_id'] + '.json')
            fixture['write_bytes'](record_path, ENC(record))
            guard.capture(record_path)
            for path in sorted(job.iterdir()):
                guard.capture(path)
            # Public receives this exact immutable initial environment.  The
            # original Rust process and real SSH capture receive the same map.
            transport.ENVIRONMENT = dict(environment)
            session = transport.Public(root / 'public', binary, root, config_path,
                controller_manifest=args.controller_manifest if installed_release else None,
                controller_sha256=manifest_sha if installed_release else None)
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

        def audit_bytes(path):
            if not os.path.lexists(path):
                return None
            assert path.is_file() and not path.is_symlink(), str(path)
            return path.read_bytes()

        def retain_audit(path, raw):
            if raw is None:
                assert not os.path.lexists(path), str(path)
                audit_observations[str(path)] = None
            else:
                expected = pin(raw)
                guard.capture(path, expected)
                audit_observations[str(path)] = expected

        def recheck_audits():
            for name, expected in audit_observations.items():
                path = Path(name)
                if expected is None:
                    assert not os.path.lexists(path), ('late completion audit', name)
                else:
                    guard.capture(path, expected)

        def compare(label, session, state, record, installed_release, environment, expect_error=False):
            nonlocal sequence
            expected, physical = reference(label, record, installed_release, environment)
            assert set(expected) == ({'error'} if expect_error else {'value'}), (label, expected)
            payload = expected['error' if expect_error else 'value']
            audit = state / 'audit/events.jsonl'
            before = audit_bytes(audit)
            params = dict(host='public_legacy', job_id=record['id'])
            raw = session.exchange(cases.tool('process_status', ENC(params), ident=sequence) + b'\n')[0]
            value = json.loads(raw)
            assert value['id'] == sequence and 'error' not in value, value
            sequence += 1
            actual = value['result']
            assert actual.get('isError', False) is expect_error, (label, actual, expected)
            content = actual['content']
            assert len(content) == 1 and content[0]['type'] == 'text', value
            text = content[0]['text']
            facts = dict(case=label, route='python-status', installed_release=installed_release,
                         initial_environment=environment, passed=True, public_response=pin(raw),
                         original_result=expected, actual_original_ssh=physical)
            if expect_error:
                assert text == payload, (label, text, payload)
                after = audit_bytes(audit)
                assert after == before, (label, 'completion audit added after transport failure')
                retain_audit(audit, after)
                facts['completion_audit_not_started'] = True
            else:
                observed = json.loads(payload)
                assert json.loads(text) == dict(observed, audit_recorded=True), (label, text, observed)
                audit_raw = audit.read_bytes()
                retain_audit(audit, audit_raw)
                evidence(label + '.audit.jsonl', audit_raw)
                lines = audit_raw.splitlines(keepends=True)
                assert len(lines) == 1 and all(line.endswith(b'\n') for line in lines)
                event = json.loads(lines[-1])
                assert type(event['at_unix_ms']) is int
                row = dict(raw=payload, recorded=True, tool=2, time=event['at_unix_ms'],
                           requested_host='public_legacy', requested_id=record['id'],
                           stored_host=record['host'], stored_id=record['id'])
                want, = finish.rust(completion_binary, [row], args.output, label + '-completion', guard)
                assert lines[-1] == want['event'].encode(), (label, event, want)
                assert text == want['pretty'], (label, text, want['pretty'])
                facts.update(full_original_pretty_equal=True, full_original_event_equal=True,
                             durable_audit=pin(audit_raw), pretty=pin(text.encode()))
            report['cases'].append(facts)
            print('PUBLIC_LEGACY_STATUS_PASS', label, flush=True)

        valid_key = 'hia-agent-' + 'd' * 64
        specs = (
            ('installed-running', False, valid_key, True, initial_base, False, False, False),
            ('installed-terminal', True, valid_key, True, initial_base, False, False, False),
            ('installed-terminal-unkeyed', True, None, True, initial_base, False, False, False),
            ('installed-running-invalid-key', False, 'not-hia-agent', True, initial_base, False, False, False),
            ('installed-terminal-missing-witness', True, valid_key, True, initial_base, False, True, False),
            ('installed-unit-binding-error', False, valid_key, True, initial_base, True, False, True),
            ('environment-running', False, valid_key, False, helper_environment, False, False, False),
            ('environment-terminal', True, valid_key, False, helper_environment, False, False, False),
            ('without-helpers-terminal', True, valid_key, False, initial_base, False, False, False),
            ('environment-admission-error', False, valid_key, False,
             dict(helper_environment, HIA_LOCAL_MCP_JOB_TERMINAL_SHA256='0' * 64), False, False, True),
        )
        absent_witnesses = []
        for label, terminal, key, installed_release, environment, wrong_unit, missing_witness, expect_error in specs:
            root, job, query, _, _ = status_scope['fixture'](label)
            if terminal:
                status_scope['terminal'](job, query, json.loads((job / 'request.json').read_bytes()))
            if missing_witness:
                witness = job / 'exit.witness.json'
                assert witness.is_file() and not witness.is_symlink()
                evidence(label + '.removed-witness.json', witness.read_bytes())
                witness.unlink()
                assert not os.path.lexists(witness)
                absent_witnesses.append(witness)
            if wrong_unit:
                query = dict(query, unit=query['unit'] + '-wrong')
            session, state, record = prepare(root, job, query, key, installed_release, environment)
            compare(label, session, state, record, installed_release, environment, expect_error)
            close(session)
            recheck_audits()
        assert all(not os.path.lexists(path) for path in absent_witnesses)
        report['absent_witnesses_terminal_reread'] = list(map(str, absent_witnesses))
        report['public_direct_python_status_qualified'] = True
        report['installed_helper_path_qualified'] = True
        report['initial_environment_helper_path_qualified'] = True
        completion_inputs.recheck()
        report['completion_original_inputs'] = dict(inputs=completion_inputs.identities(),
            absent_paths=sorted(map(str, completion_inputs.missing)))
        guard.tree(args.output)
        guard.recheck()
        recheck_audits()
        report.update(status='PASS', actual_ssh_qualified=True, all_captured_inputs_terminal_reread=True,
                      audit_files_observed_after_each_close_and_at_terminal=audit_observations,
                      actual_binary=construction['binary_identity'], sessions=[x.receipt for x in sessions],
                      qualification_inputs=guard.items, original_completion_owner_executed=True,
                      complete_original_status_and_ssh_methods_executed=True,
                      actual_original_helper_execution=True,
                      legacy_endpoint_scope='literal Python command over real SSH; installed and initial-environment helper acquisition; system and pool remain separate')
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
