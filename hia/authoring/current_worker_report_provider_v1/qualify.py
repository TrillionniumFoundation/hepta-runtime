#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Native request/control/report/wire -> original ordinary Runtime qualification.

The durable controller, SSH transport and sealed keeper are outside this gate.
No production source or process security setting is changed.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
import time
import traceback
import types
import zlib

TARGET = 'ffce39e100f3d6d1faae7868f36de835e13ecd9e'
TREE = '83afe9c8e142b3e931080639ec8490ac9a89eab9'
PROVIDER = 'src/mcp/hia_provider.rs'
PROVIDER_PIN = {'bytes': 89979, 'sha256': 'cef2183bafd58fbe1f1cd94f9729d7334f0cd0aadd387a8d6900ff25cb0a1ad1'}
HELPER = 'tests/hia_native_helper_mcp_integration.py'
HELPER_PIN = {'bytes': 513782, 'sha256': '817ae3756ee67b304bc46090189b47aec295635c5adc67367706c44f743417b6'}
COMPONENT_PIN = {'bytes': 8271, 'sha256': 'b05d8d879f02d9e324f7406f7620ee62ddf72c66e024a9d736732d394e94ffc4'}
REPORT_COMPONENT_PIN = {'bytes': 9130, 'sha256': '248b4d64964e5bf5fd4199adbb72430c3e34a40111ffa60ca9cd051da8308362'}
FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')


def require(value, why):
    if not value:
        raise ValueError(why)


def encode(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False) + '\n').encode()


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def physical(path):
    path = Path(path)
    require(path.resolve(strict=True) == path, 'canonical original path required')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    stamp = lambda s: tuple(getattr(s, field) for field in FIELDS)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'single regular original required')
        chunks, remaining = [], info.st_size + 1
        while remaining:
            part = os.read(fd, min(1 << 20, remaining))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        raw = b''.join(chunks)
        require(len(raw) == info.st_size and stamp(info) == stamp(os.fstat(fd)) == stamp(path.lstat()),
                'original bytes or identity changed during capture')
        return raw, stamp(info)
    finally:
        os.close(fd)


class Capture:
    def __init__(self):
        self.files = {}

    def take(self, path, expected=None):
        path = Path(path)
        item = physical(path)
        require(expected is None or pin(item[0]) == expected, 'original pin differs: ' + str(path))
        require(self.files.setdefault(path, item) == item, 'original capture changed: ' + str(path))
        return item[0]

    def recheck(self):
        for path, item in self.files.items():
            require(physical(path) == item, 'original custody changed: ' + str(path))


def git(root, *args):
    return subprocess.check_output(['/usr/bin/git', '--no-replace-objects', '-C', str(root), *args],
        env=dict(os.environ, GIT_TERMINAL_PROMPT='0', GIT_NO_LAZY_FETCH='1', GIT_OPTIONAL_LOCKS='0'), timeout=120)


def source_snapshot(root, commit, tree):
    require(git(root, 'rev-parse', 'HEAD').decode().strip() == commit
            and git(root, 'rev-parse', 'HEAD^{tree}').decode().strip() == tree
            and not git(root, 'status', '--porcelain', '--untracked-files=all'), 'exact pristine source tuple required')
    result = {}
    for row in git(root, 'ls-tree', '-r', '-z', 'HEAD').split(b'\0'):
        if not row:
            continue
        meta, name = row.split(b'\t', 1)
        mode, kind, oid = meta.split()
        require(kind == b'blob' and mode in (b'100644', b'100755'), 'complete ordinary Git source required')
        raw, identity = physical(root / name.decode())
        require(hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == oid.decode()
                and bool(identity[2] & 0o111) == (mode == b'100755'), 'source Git bytes or executable mode differ')
        result[name.decode()] = {'blob': oid.decode(), 'mode': mode.decode(), **pin(raw), 'physical': identity}
    return result


def load_captured(name, path, raw):
    require(name not in sys.modules, 'source module identity already occupied')
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    except BaseException:
        if sys.modules.get(name) is module:
            del sys.modules[name]
        raise
    return module


def captured_command(path, raw):
    # Keep the complete captured helper below the kernel per-argument bound.
    data = base64.b85encode(zlib.compress(raw, 9))
    return ('import base64,zlib,sys;__file__=' + repr(str(path)) + ';sys.argv[0]=__file__;'
            'exec(compile(zlib.decompress(base64.b85decode(' + repr(data)
            + ')),__file__,"exec",dont_inherit=True),globals())')


class Observer:
    def __init__(self, binary, config, workdir, output):
        self.error = (output / 'provider.stderr').open('xb')
        self.process = subprocess.Popen([str(binary), str(config), str(workdir)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.error, bufsize=0, start_new_session=True)
        self.pending = b''

    def call(self, message):
        raw = encode(message)
        self.process.stdin.write(raw)
        self.process.stdin.flush()
        deadline = time.monotonic() + 30
        while b'\n' not in self.pending:
            require(time.monotonic() < deadline, 'original Rust observer response exceeded 30 seconds')
            ready, _, _ = select.select([self.process.stdout], [], [], min(1, deadline - time.monotonic()))
            if ready:
                chunk = os.read(self.process.stdout.fileno(), 65536)
                require(chunk, 'original Rust observer closed before its complete response')
                self.pending += chunk
                require(len(self.pending) <= 4 << 20, 'bounded complete observer response required')
        line, self.pending = self.pending.split(b'\n', 1)
        return json.loads(line)

    def close(self):
        if self.process.poll() is None:
            self.process.stdin.write(encode({'action': 'exit'}))
            self.process.stdin.flush()
            self.process.stdin.close()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait()
                raise
        self.error.close()
        require(self.process.returncode == 0, 'original Rust observer did not finish normally')


def checked_wire(value):
    require(value.get('ok') is True and set(value) == {'ok', 'result'}
            and set(value['result']) == {'wire_json'}, 'original Rust report validator rejected')
    raw = value['result']['wire_json']
    require(type(raw) is str, 'original wire bytes omitted')
    wire = json.loads(raw)
    response = wire.get('structuredContent')
    content = wire.get('content')
    require(type(response) is dict and type(content) is list and len(content) == 1
            and set(content[0]) == {'type', 'text'} and content[0]['type'] == 'text'
            and type(content[0]['text']) is str and encode(json.loads(content[0]['text'])) == encode(response)
            and wire.get('isError') is (response.get('status') in ('rejected', 'unknown')),
            'actual Rust wire lost its complete domain response')
    return response, raw.encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'instrumented', 'binary', 'hepta', 'construction', 'cold', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    for name in ('hepta-commit', 'hepta-tree'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    os.umask(0o022)
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            'unoptimized isolated captured execution required')
    runtime, hepta, output = args.runtime.resolve(strict=True), args.hepta.resolve(strict=True), args.output.absolute()
    output.mkdir(mode=0o700)
    private, inputs = output / 'private', output / 'inputs'
    private.mkdir(mode=0o700)
    inputs.mkdir(mode=0o700)
    report = {'schema': 'hepta.runtime.worker-request-control-report-provider.v1', 'status': 'STARTED',
        'runtime': {'commit': TARGET, 'tree': TREE}, 'hepta': {'commit': args.hepta_commit, 'tree': args.hepta_tree},
        'scope': {'ordinary_Rust_request_report_and_wire': True, 'actual_Worker_processes': True,
            'native_result_decision_and_JSON': True, 'journal_and_ledger_native': True,
            'request_JSON_canonical_digest_and_admission_native': True,
            'selected_helpers': 7, 'base_helpers': 5, 'report_companions': 2,
            'worker_control_report_and_wire_native': True,
            'slot_owners': 3, 'identity_companion': True,
            'foreign_request_materialization_is_python': True,
            'MCP_transport_qualified': False, 'SSH_qualified': False, 'durable_controller_qualified': False,
            'sealed_keeper_qualified': False, 'process_cgroup_profile_qualified': False,
            'native_entry_counts_independently_measured': False, 'whole_worker_native': False,
            'production_activated': False, 'whole_runtime_replaced': False}, 'worker_calls': []}
    started = time.monotonic()
    capture = Capture()
    observer = consumer = journal = None
    code = 1
    def save():
        report['elapsed_seconds'] = time.monotonic() - started
        (output / 'REPORT.json').write_bytes(encode(report))
    try:
        before = {'runtime': source_snapshot(runtime, TARGET, TREE),
                  'hepta': source_snapshot(hepta, args.hepta_commit, args.hepta_tree)}
        (output / 'SOURCE_BEFORE.json').write_bytes(encode(before))
        helper_raw = capture.take(runtime / HELPER, HELPER_PIN)
        provider_raw = capture.take(runtime / PROVIDER, PROVIDER_PIN)
        author = Path(__file__).resolve().parent
        component_path = author.parent / 'current_worker_request_provider_v1' / 'request_component.py'
        component_raw = capture.take(component_path, COMPONENT_PIN)
        component = load_captured('_five_owner_request_component', component_path, component_raw)
        report_path = author / 'report_component.py'
        report_raw = capture.take(report_path, REPORT_COMPONENT_PIN)
        report_reader = load_captured('_worker_control_report_component', report_path, report_raw)
        capture.take(Path(__file__).resolve())
        retained_author = author.parent / 'current_slot_result_provider_v1'
        observer_raw = capture.take(retained_author / 'observer.rs')
        main_raw = capture.take(retained_author / 'main.rs')
        require(git(args.instrumented, 'rev-parse', 'HEAD').decode().strip() == TARGET
                and git(args.instrumented, 'rev-parse', 'HEAD^{tree}').decode().strip() == TREE,
                'observer compilation does not select the original Runtime tuple')
        def instrumented_snapshot():
            files = {}
            for name, original in before['runtime'].items():
                raw, stamp = physical(args.instrumented / name)
                expected = pin(provider_raw + b'\n' + observer_raw) if name == PROVIDER else {
                    key: original[key] for key in ('bytes', 'sha256')}
                require(pin(raw) == expected and bool(stamp[2] & 0o111) == (original['mode'] == '100755'),
                        'observer changed an original source body: ' + name)
                files[name] = {**pin(raw), 'physical': stamp}
            require(physical(args.instrumented / 'examples/hia_slot_provider_observer.rs')[0] == main_raw,
                    'observer example differs from captured source')
            return files
        observer_sources = instrumented_snapshot()
        (output / 'OBSERVER_SOURCES_BEFORE.json').write_bytes(encode(observer_sources))
        helper = load_captured('_ordinary_slot_original_helper', runtime / HELPER, helper_raw)
        imported = helper.prepare_source_imports([runtime, hepta], private / 'import-cache')
        sys.path.insert(0, str(hepta))
        from tools.hia_agent_native_qualification import ToolClient, Session, scripted_loop, campaign_binding
        compiler, cold_raw, cold_binding = helper.admit_cold_compiler(hepta, args.cold)
        capture.take(args.cold, pin(cold_raw))
        construction = json.loads(capture.take(args.construction / 'REPORT.json'))
        require(construction['status'] == 'CONSTRUCTION_AND_INSTALLATION_MANIFEST_PASS'
                and construction['runtime_commit'] == TARGET and construction['hepta_commit'] == args.hepta_commit
                and construction['source_unchanged'] is True, 'same-source actual construction required')
        require(construction['schema'] == 'hepta.runtime.current-worker-control-report-construction.v1'
                and construction['selected_helpers'] == 7 and construction['base_helpers'] == 5
                and construction['report_companions'] == 2
                and construction['worker_control_report_and_wire_native'] is True
                and construction['slot_owners'] == 3
                and construction['request_owner'] is True and construction['identity_companion'] is True
                and construction['worker_business_execution_qualified'] is False
                and construction['whole_worker_native'] is False
                and construction['production_activated'] is False, 'explicit seven-image Worker preparation required')
        request_source = pin(capture.take(hepta / component.SOURCE))
        identity_source = pin(capture.take(hepta / component.IDENTITY_SOURCE))
        require(request_source == construction['worker_request_source']
                and identity_source == construction['identity_source'], 'actual current application source differs')
        report_sources = {name: pin(capture.take(hepta / path))
                          for name, path in report_reader.SOURCES.items()}
        require(report_sources == construction['worker_report_sources'],
                'actual report and wire sources differ from construction')
        slot = args.construction / 'native-slot-status'
        preparation = json.loads(capture.take(slot / 'preparation.json'))
        def components():
            observed = helper.inspect_native_slot_status_components(slot,
                compiler_sha256=preparation['compiler_sha256'], cold_report_sha256=preparation['cold_report_sha256'],
                cold_profile=preparation['cold_profile'], source_manifest=preparation['source_manifest'],
                source_inputs=preparation['source_inputs'], native_result=True)
            require(observed == {name: preparation[name] for name in ('identities', 'files')},
                    'actual three-owner constructor outputs changed')
            for row in observed['files'].values():
                capture.take(Path(row['path']), {name: row[name] for name in ('bytes', 'sha256')})
            selection = dict(compiler_sha256=preparation['compiler_sha256'],
                cold_report_sha256=preparation['cold_report_sha256'],
                cold_profile=preparation['cold_profile'], source_manifest=preparation['source_manifest'])
            request = component.inspect(capture, args.construction / 'worker-request',
                                        source_input=request_source, **selection)
            identity = component.inspect_identity(capture, args.construction / 'identity',
                                                 source_input=identity_source, **selection)
            require(request == construction['worker_request_component']
                    and identity == construction['identity_component'], 'original request or identity build changed')
            base_selected = component.inspect_bundle(capture, args.construction / 'native-helpers.json',
                identity=identity, slot_identities=preparation['identities'], request=request)
            require(base_selected == construction['base_selected_bundle'], 'actual five-owner bundle differs')
            report_component = report_reader.inspect(capture, args.construction / 'worker-report',
                compiler_sha256=preparation['compiler_sha256'],
                cold_report_sha256=preparation['cold_report_sha256'],
                source_manifest=preparation['source_manifest'], source_inputs=report_sources)
            require(report_component == construction['worker_report_component'],
                    'actual report and wire constructions changed')
            selected = report_reader.inspect_worker_bundle(capture,
                args.construction / 'worker-native-bundle.json', helpers=base_selected, report=report_component)
            require(selected == construction['selected_bundle'], 'actual v2 Worker selection differs')
            report['worker_report_component'] = report_component
            report['base_selected_bundle'] = base_selected
            report['worker_request_component'] = request
            report['identity_component'] = identity
            report['selected_bundle'] = selected
            capture.recheck()
            return observed
        components()
        require(preparation['compiler_sha256'] == helper.digest(compiler)
                and preparation['cold_report_sha256'] == pin(cold_raw)['sha256'], 'constructed owners belong to another cold')
        bundle = args.construction / 'worker-native-bundle.json'
        bundle_raw = capture.take(bundle)
        bundle_sha = pin(bundle_raw)['sha256']
        base_bundle_raw = capture.take(args.construction / 'native-helpers.json')
        for row in json.loads(base_bundle_raw)['helpers']:
            manifest_raw = capture.take(Path(row['manifest_path']))
            require(pin(manifest_raw)['sha256'] == row['manifest_sha256'], 'actual helper manifest differs')
        pins = json.loads(capture.take(args.construction / 'installation.stdout.json'))
        require(pins == construction['installation'] and pins['native_helpers_sha256'] == bundle_sha
                and pins['catalog_sha256'] == helper.digest(hepta / 'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json')
                == helper.digest(runtime / 'src/mcp/hia_tool_catalog.json'), 'same current installation required')
        environment = helper.clean_environment()
        environment['PYTHONDONTWRITEBYTECODE'] = '1'
        state = private / 'worker-state'
        config = {'state_dir': str(private / 'controller-state'), 'controller_workspace_roots': [str(output)],
            'hosts': {'qualification': {'execution_mode': 'operator', 'ssh_target': 'direct-observation.invalid',
                'platform': 'linux', 'remote_state_dir': str(private / 'unexecuted-owner-state'),
                'allow_execute': True, 'allow_write': True, 'allow_job_network': True,
                'allow_detached_fallback': False,
                'allowed_read_path_prefixes': [str(hepta), str(output), str(args.construction), str(Path(sys.executable).parent), '/usr/bin'],
                'allowed_write_path_prefixes': [str(output)]}},
            'hia_worker': {'host': 'qualification', 'python_executable': sys.executable,
                'working_directory': str(hepta), 'state_root': str(state), 'artifact_roots': [str(inputs)], **pins,
                'native_helpers_manifest': str(bundle), 'timeout_seconds': 120, 'memory_max_bytes': 1073741824}}
        config_path = output / 'runtime-config.json'
        config_path.write_bytes(encode(config))
        capture.take(config_path)
        # Reuse the exact original compiled observer; every original source body
        # is independently checked above and after the actual new Worker calls.
        binary_pin = {'bytes': 12269344, 'sha256': '9362e4e3a50a90fe12873f079fee3b09e81dda31f6b8e40e590e187c09b9ed0b'}
        capture.take(args.binary, binary_pin)
        report['original_observer_binary'] = binary_pin
        report['new_Rust_compilation_claimed'] = False
        observer = Observer(args.binary, config_path, output, output)
        journal = (output / 'calls.jsonl').open('xb')
        consumer = helper.Consumer([sys.executable, '-I', '-B', '-c', captured_command(runtime / HELPER, helper_raw),
            '--consumer', '--hepta', str(hepta), '--bundle', str(bundle), '--bundle-sha256', bundle_sha,
            '--state-root', str(state), '--artifact-root', str(inputs), '--import-cache', str(private / 'consumer-cache')],
            cwd=hepta, env=environment, output=output, journal=journal)
        require(consumer.result('installation') == pins, 'actual persistent lease consumer selected different helpers')
        report['installation'] = pins
        report['cold'] = {'report': pin(cold_raw), 'source_binding': cold_binding}
        last = {}
        def call(tool, arguments):
            capture.recheck()
            label = 'call' + str(len(report['worker_calls']) + 1)
            prepared = observer.call({'action': 'prepare', 'label': label, 'tool': tool, 'arguments': arguments})
            require(prepared.get('ok') is True, 'original Rust admission refused: ' + json.dumps(prepared))
            value = prepared['result']
            params = value['params']
            require(params['executable'] == sys.executable and params['cwd'] == str(hepta)
                    and params['timeout_seconds'] == 120 and params['memory_max_bytes'] == 1073741824
                    and params['host'] == 'qualification', 'original configured execution selection differs')
            case = output / label
            case.mkdir()
            (case / 'prepared.json').write_bytes(encode(prepared))
            require(type(params['args']) is list and all(type(item) is str for item in params['args']),
                    'complete original Worker argv required')
            for flag, expected in (('--native-helpers-manifest', str(bundle)),
                                   ('--expected-native-helpers-sha256', bundle_sha)):
                require(params['args'].count(flag) == 1, 'original provider omitted or repeated native selection')
                index = params['args'].index(flag)
                require(index + 1 < len(params['args']) and params['args'][index + 1] == expected,
                        'original Worker selected another helper bundle')
            argv = [params['executable'], *params['args']]
            began = time.monotonic()
            with (case / 'worker.stdout').open('xb') as stdout, (case / 'worker.stderr').open('xb') as stderr:
                child = subprocess.run(argv, input=params['stdin'].encode(), cwd=params['cwd'],
                    env=dict(environment, **params['env']), stdout=stdout, stderr=stderr, timeout=params['timeout_seconds'])
            raw, errors = (case / 'worker.stdout').read_bytes(), (case / 'worker.stderr').read_bytes()
            validation = observer.call({'action': 'validate', 'label': label, 'stdout': raw.decode('utf-8'), 'exit_code': child.returncode})
            (case / 'validation.json').write_bytes(encode(validation))
            response, wire = checked_wire(validation)
            (case / 'wire.json').write_bytes(wire)
            row = {'label': label, 'tool': tool, 'arguments': arguments, 'params': params, 'returncode': child.returncode,
                'seconds': time.monotonic() - began, 'stdout': pin(raw), 'stderr': pin(errors), 'wire': pin(wire), 'response': response}
            report['worker_calls'].append(row)
            last.clear(); last.update(label=label, stdout=raw, response=response)
            capture.recheck(); save()
            return response
        catalog = hepta / 'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json'
        campaign = campaign_binding('ordinary-slot-' + TARGET[:12] + '-' + args.hepta_commit[:12])
        observations = {}
        fields = ('target_slot', 'current', 'active_artifact', 'context', 'in_flight_leases', 'snapshot_is_adoption_authority')
        def observe(label):
            arguments = {'catalog_sha256': pins['catalog_sha256'], 'request_key': campaign['request_prefix'] + '/slot-status/' + label,
                         'target_slot': campaign['target_slot']}
            before_slot = {key: value for key, value in consumer.result('inspect', slot=campaign['target_slot']).items() if key in fields}
            response = call('hia_slot_status', arguments)
            after_slot = {key: value for key, value in consumer.result('inspect', slot=campaign['target_slot']).items() if key in fields}
            require(before_slot == after_slot and set(before_slot) == set(fields), 'snapshot changed ordinary slot or lease state')
            helper.validate_native_slot_status_observation(response, arguments=arguments,
                identities=preparation['identities'], expected_snapshot=before_slot)
            observations[label] = {'arguments': arguments, 'response': response, 'snapshot': before_slot}
            return response
        missing = observe('missing')
        require(missing['result']['present'] is False, 'ordinary scenario did not start with an absent slot')
        def with_rollback(tool, arguments):
            if tool != 'hia_rollback':
                return call(tool, arguments)
            lease = consumer.result('acquire', slot=arguments['target_slot'])
            require(lease['generation'] == arguments['expected_current']['generation'], 'original lease selected a foreign generation')
            helper.invocation_matches(consumer.result('invoke', lease=lease), lease)
            held = observe('held-before-rollback')
            require(held['result']['in_flight_leases'] == 1, 'held lease was not observed')
            response = call(tool, arguments)
            helper.invocation_matches(consumer.result('invoke', lease=lease), lease)
            require(call('hia_slot_status', observations['held-before-rollback']['arguments']) == held,
                    'actual Worker journal replay refreshed its original observation')
            fresh = observe('held-after-rollback')
            require(fresh['result']['current'] == response['result']['current']
                    and fresh['result']['current']['epoch'] != held['result']['current']['epoch']
                    and fresh['result']['active_artifact'] != held['result']['active_artifact']
                    and fresh['result']['in_flight_leases'] == 1, 'fresh snapshot lost rollback or retained lease')
            following = consumer.result('acquire', slot=arguments['target_slot'])
            require(following['generation'] == arguments['retained_generation'], 'following lease missed retained baseline')
            helper.invocation_matches(consumer.result('invoke', lease=following), following)
            require(consumer.result('release', lease=following)['released'] is True
                    and consumer.result('release', lease=lease)['released'] is True, 'real leases did not release')
            rejected = consumer.call('invoke', lease=lease)
            require(rejected.get('ok') is False and rejected.get('error', {}).get('code') == 'E_HIA_LEASE',
                    'released real lease remained callable')
            released = observe('released')
            require(released['result']['current'] == fresh['result']['current']
                    and released['result']['in_flight_leases'] == 0, 'fresh observation missed durable release')
            report['lease'] = {'original': lease, 'following': following, 'released_refusal': rejected}
            return response
        client = ToolClient(with_rollback, catalog_path=catalog, journal=lambda row: helper.record(journal, row))
        session = Session(client, prefix=campaign['request_prefix'])
        report['scenario'] = scripted_loop(session, target_slot=campaign['target_slot'])
        require(set(observations) == {'missing', 'held-before-rollback', 'held-after-rollback', 'released'}
                and {row['tool'] for row in client.records} == set(client.tools) - {'hia_slot_status'},
                'complete original eleven-tool scenario and four snapshots required')
        require(call('hia_slot_status', observations['missing']['arguments']) == missing,
                'actual journal replay refreshed original absence after slot creation')
        report['observations'] = observations
        # Test actual production validator refusals against one bound original request.
        original = json.loads(last['stdout'])
        mutations = []
        for field in ('request_sha256', 'profile_sha256', 'catalog_sha256', 'worker_sha256', 'backend_sha256', 'native_helpers_sha256'):
            changed = copy.deepcopy(original); changed[field] = '0' * 64
            mutations.append((field, changed, 0))
        for field, value in (('schema', 'foreign'), ('tool', 'hia_read'), ('complete', False), ('unexpected', True)):
            changed = copy.deepcopy(original); changed[field] = value
            mutations.append((field, changed, 0))
        mutations.append(('nonzero_exit', original, 1))
        failures = []
        for name, body, exit_code in mutations:
            answer = observer.call({'action': 'validate', 'label': last['label'], 'stdout': encode(body).decode(), 'exit_code': exit_code})
            require(answer.get('ok') is False, 'original Rust accepted mismatched Worker report: ' + name)
            failures.append({'case': name, 'response': answer})
        answer = observer.call({'action': 'validate', 'label': last['label'], 'stdout': last['stdout'].decode(), 'exit_code': 0})
        require(checked_wire(answer)[0] == last['response'], 'negative reports changed original in-memory request')
        report['original_report_refusals'] = failures
        observer.close(); observer = None
        consumer.close(); consumer = None
        components()
        require([helper.source_import_inventory(root) for root in (runtime, hepta)] == imported,
                'ordinary Python import sources changed')
        require(source_snapshot(runtime, TARGET, TREE) == before['runtime']
                and source_snapshot(hepta, args.hepta_commit, args.hepta_tree) == before['hepta'], 'complete source tuple changed')
        require(instrumented_snapshot() == observer_sources, 'actual observer compilation source changed')
        capture.recheck()
        require(len(report['worker_calls']) == 45 and len(failures) == 11,
                'complete original 45 Worker calls and 11 report refusals required')
        report.update(status='ORDINARY_PROVIDER_NATIVE_REQUEST_REPORT_AND_SLOT_PASS', complete_original_tools=11,
            complete_slot_snapshots=4, report_refusals=len(failures), source_unchanged=True,
            same_original_journal_replay=True, whole_input_custody=True)
        code = 0
    except BaseException:
        report.update(status='FAIL', error=traceback.format_exc())
    finally:
        for name, item in (('observer', observer), ('consumer', consumer)):
            if item is not None:
                try:
                    item.close()
                except BaseException:
                    report.setdefault('cleanup_errors', {})[name] = traceback.format_exc()
                    report['status'] = 'FAIL'; code = 1
        if journal is not None:
            journal.close()
        save()
    print(json.dumps({'status': report['status'], 'calls': len(report['worker_calls']), 'output': str(output)}), flush=True)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
