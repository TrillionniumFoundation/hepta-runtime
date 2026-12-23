"""Build the eight declared Core read business roles with development B3.

The current source author, every bounded compiler/packer call, all original
mapped controls and the existing standalone process controls are retained.
This component grants no cold, installed Worker or ordinary MCP authority.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import base64
import importlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
import traceback
import types
import unittest
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
from experiments.hia_native_worker_read_declared_v1 import current_profile as current
from experiments.hia_native_worker_read_declared_v1 import schema_contract
from experiments.hia_native_worker_read_declared_v1 import current_business_author as author
from experiments.hia_native_worker_read_recovery_v1 import current_author as business
from experiments.hia_native_worker_read_recovery_v1 import stdio_author as stdio
from experiments.hia_native_worker_read_recovery_v1 import qualify_components as controls
from experiments.hia_native_worker_read_recovery_v1.build_store import NativeStages, save
from experiments.hia_native_worker_read_recovery_v1.compile_programs import B3_BYTES, B3_SHA256, B3_SOURCE, B3_SOURCE_PIN
ROOT, HERE = (_package_context.current().core_root, Path(__file__).resolve().parent)
RETAINED = _package_context.current().core_root / 'experiments' / 'hia_native_worker_read_recovery_v1'
PROFILE = 'declared-native-read-business-development-v1'
PACKERS = ('retained_read_stdio_packer', 'agent_journal_stdio_packer')
PROGRAM_PINS = schema_contract.load()['business_programs']
DRIVERS = tuple(dict.fromkeys((*author.DRIVERS, 'experiments/hia_native_worker_read_declared_v1/build_business.py', 'experiments/hia_native_worker_read_declared_v1/schema_contract.py', 'experiments/hia_native_worker_read_declared_v1/schema_modules.py', 'experiments/hia_native_worker_read_declared_v1/GENERATED_PROGRAMS.json', *('experiments/hia_native_worker_read_recovery_v1/' + name for name in ('build_store.py', 'compile_programs.py', 'qualify_components.py', 'COMPONENT_CONTROL_PINS.json', 'build_stdio.py', 'schema_modules.py', 'current_profile.py', 'CURRENT_CORE_PINS.json')), 'experiments/hia_native_worker_release_recovery_v1/source_admission.py')))
EXTENSIONS = DRIVERS
ENTRY_MODULES = ('experiments.hia_native_worker_read_declared_v1.build_business', 'experiments.hia_native_worker_read_declared_v1.current_business_author', 'experiments.hia_native_worker_read_recovery_v1.build_stdio', 'experiments.hia_native_worker_read_recovery_v1.build_store', 'experiments.hia_native_worker_read_recovery_v1.qualify_components', 'experiments.hia_native_worker_read_declared_v1.schema_modules', 'hepta.hia_agent_store', 'hepta.hia_agent_contract', 'hepta.hia_json_preflight_native', 'tools.qualify_hia_selfhost', 'tools.qualify_hia_selfhost_cli', 'tools.hia_selfhost_child')
require, canonical = (current.require, current.canonical)

def capture_controls():
    raw = admission.read_regular(RETAINED / 'COMPONENT_CONTROL_PINS.json')
    value = json.loads(raw, object_pairs_hook=admission.unique_object)
    require(value.get('schema') == 'hepta.hia.current-retained-read-component-controls.v1' and value.get('core') == {'commit': admission.CORE_COMMIT, 'tree': admission.CORE_TREE} and (value.get('historical') == {'commit': admission.HISTORICAL_COMMIT, 'tree': admission.HISTORICAL_TREE}) and (tuple(value.get('historical_files', {})) == controls.CONTROL_FILES), 'complete original business control inventory differs')
    captured = {name: admission.capture(RETAINED / 'controls', name, value['historical_files'][name]) for name in controls.CONTROL_FILES}
    return (raw, captured)

def page_oracle(baseline, source_asts):
    """Use the actual declared Core method AST only as an in-memory test reference."""
    from hepta.hia_agent_store import wire, digest, reject
    source = admission.capture(ROOT, 'hepta/hia_agent_service.py', baseline['core_files']['hepta/hia_agent_service.py'])
    node = controls.named_node(source, '_hia_read', owner='HIAAgentService')
    namespace = {'base64': base64, 'wire': wire, 'digest': digest, 'reject': reject}
    controls.execute_nodes([node], namespace, 'current-declared:HIAAgentService._hia_read')
    source_asts['current_declared_HIAAgentService._hia_read'] = controls.ast_pin(node)

    def reference(data, offset, limit):
        ref = {'id': 'component-page', 'sha256': admission.pin(data)['sha256'], 'uri': 'hia://artifacts/component-page'}
        inserted = []

        class FixtureStore:
            db = None

            def get(self, observed):
                require(observed == ref, 'reference fixture identity differs')
                return (data, None)

            def execute(self, sql, values):
                if sql == 'SELECT * FROM cursors WHERE id=?':
                    require(values == ('fixture-original-offset',), 'reference cursor differs')
                    return types.SimpleNamespace(fetchone=lambda: {'artifact_id': ref['id'], 'sha256': ref['sha256'], 'offset': offset})
                require(sql == 'INSERT OR IGNORE INTO cursors VALUES (?,?,?,?)' and len(values) == 4, 'reference fixture operation differs')
                inserted.append(values)
        store = FixtureStore()
        store.db = store
        value = namespace['_hia_read'](types.SimpleNamespace(store=store), {'artifact': ref, 'cursor': 'fixture-original-offset', 'max_bytes': limit})
        require(len(inserted) <= 1, 'reference created multiple cursors')
        return (value['encoding'], value['content'], inserted[0][3] if inserted else None)
    return reference

def imported_sources(baseline, frozen):
    from experiments.hia_native_worker_read_declared_v1.schema_modules import current_imports
    return current_imports(baseline, frozen)

def preflight():
    """Resolve every actual business control import without executing an image."""
    baseline, baseline_raw = current.load_manifest()
    before = current.capture_core(ROOT, baseline)
    frozen = {name: admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}
    modules = {name: importlib.import_module(name) for name in ENTRY_MODULES}
    require(callable(modules['tools.qualify_hia_selfhost'].compile_stage) and callable(modules['tools.qualify_hia_selfhost_cli'].inspect_executable) and callable(modules['experiments.hia_native_worker_read_recovery_v1.build_stdio'].standalone_controls), 'original bounded compilation or process control entry is absent')
    manifest, captured = capture_controls()
    asts = {}
    reference = page_oracle(baseline, asts)

    def no_native(*_args, **_kwargs):
        raise admission.SourceRefused('source preflight attempted native execution')
    images = {name: types.SimpleNamespace(_entry=no_native) for name in business.PROGRAMS}
    page, store, request = controls.recovered_suite(captured, images, None, reference, asts)
    classes = (page, store, *controls.additional_controls(images, request))
    suite = unittest.TestSuite((unittest.defaultTestLoader.loadTestsFromTestCase(cls) for cls in classes))
    require(suite.countTestCases() == 23, 'complete original mapped suite differs')
    loaded = imported_sources(baseline, frozen)
    require(current.capture_core(ROOT, baseline) == before and current.load_manifest()[1] == baseline_raw and (capture_controls() == (manifest, captured)), 'business preflight source changed')
    for name, pin in frozen.items():
        require(admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) == pin, 'business preflight extension changed')
    return {'schema': 'hepta.hia.declared-business-import-preflight.v1', 'core': current.CORE, 'catalog': current.CATALOG, 'passed': True, 'entry_modules': list(ENTRY_MODULES), 'loaded_repository_sources': loaded, 'complete_core_source_files': len(before), 'original_tests_constructed': 23, 'original_control_manifest': admission.pin(manifest), 'source_asts': asts, 'native_target_entries': 0, 'source_after': True, **{key: False for key in current.FALSE_BOUNDARIES}}

def run_child(argv, output, label, timeout):
    """Keep the original request and partial streams for every bounded outcome."""
    require(label in ('source-import-preflight', 'source-author') and type(timeout) is int and (timeout == (30 if label == 'source-import-preflight' else 90)), 'closed source child budget required')
    temporary_root = Path(output).absolute() / (label + '-temporary')
    temporary_root.mkdir(mode=448)
    request = {'argv': argv, 'cwd': str(ROOT), 'env': {'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1', 'TMPDIR': str(temporary_root)}, 'timeout_seconds': timeout}
    save(output / (label + '.request.json'), canonical(request))
    stdout = stderr = b''
    record = {'returncode': None, 'timed_out': False, 'launched': False}
    primary = None
    started = time.monotonic()
    try:
        result = subprocess.run(argv, cwd=ROOT, env=request['env'], capture_output=True, timeout=timeout, check=False)
        stdout, stderr = (result.stdout, result.stderr)
        record.update(returncode=result.returncode, launched=True)
        return result
    except BaseException as exc:
        primary = exc
        record['error'] = repr(exc)
        if isinstance(exc, subprocess.TimeoutExpired):
            stdout, stderr = (exc.stdout or b'', exc.stderr or b'')
            record.update(timed_out=True, launched=True)
        raise
    finally:
        record.update(elapsed_seconds=time.monotonic() - started, stdout=admission.pin(stdout), stderr=admission.pin(stderr))
        errors = []
        for suffix, raw in (('.stdout', stdout), ('.stderr', stderr), ('.process.json', canonical(record))):
            try:
                save(output / (label + suffix), raw)
            except BaseException as exc:
                errors.append(exc)
        if errors:
            detail = '; '.join(map(repr, errors))
            if primary is not None:
                primary.add_note('Source child evidence retention failed: ' + detail)
            else:
                raise admission.SourceRefused(detail) from errors[0]

def admit_author(report, drivers, before):
    require(type(report) is dict and report.get('schema') == 'hepta.hia.current-native-read-business-author-replay.v2' and (report.get('profile') == author.PROFILE) and (report.get('status') == 'DECLARED_BUSINESS_SOURCES_REPRODUCED') and (report.get('core') == current.CORE) and (report.get('catalog') == current.CATALOG) and (type(report.get('complete_core_source_files')) is int) and (report['complete_core_source_files'] == current.FILES) and (report.get('complete_core_snapshot') == admission.pin(canonical(before))) and (report.get('driver_sources') == {name: admission.pin(drivers[name]) for name in author.DRIVERS}) and (report.get('current_input_manifest') == admission.pin(drivers['experiments/hia_native_worker_read_declared_v1/CURRENT_REQUEST_SOURCE_PINS.json'])) and (report.get('programs') == PROGRAM_PINS) and (report.get('role_programs') == business.ROLE_PROGRAMS) and (report.get('role_modes') == stdio.ROLE_MODES) and (set(report.get('role_prefixes', {})) == set(business.ROLE_PROGRAMS)) and (report.get('current_mcp_author_source_count') == 220) and (type(report.get('native_target_entries')) is int) and (report['native_target_entries'] == 0) and (report.get('source_after') is True) and (report.get('frozen_programs_checked') is True) and (report.get('source_generation_only') is True) and all((report.get(key) is False for key in current.FALSE_BOUNDARIES)), 'complete current business author relation differs')
    inputs = json.loads(drivers['experiments/hia_native_worker_read_declared_v1/CURRENT_REQUEST_SOURCE_PINS.json'])
    require(report.get('current_author_inputs') == {name: {'bytes': pin['bytes'], 'sha256': before[name]['sha256']} for name, pin in inputs['current_files'].items()}, 'current business input identities differ')

def packed_relation(role, prefix, declaration, images):
    require(type(role) is str and role in business.ROLE_PROGRAMS and (type(declaration) is dict) and (set(declaration) == {'mode', 'prefix', 'calls', 'images'}) and (type(prefix) is bytes) and (len(prefix) > 176) and (admission.pin(prefix) == declaration['prefix']) and (prefix[:7] == b'\x7fELF\x02\x01\x01') and (struct.unpack_from('<HHI', prefix, 16) == (2, 62, 1)), 'complete business prefix relation differs')
    names = declaration['images']
    if role == stdio.JOURNAL_ROLE:
        require(names == ['agent_journal', 'agent_journal_transport'] and declaration['mode'] == 'journal-two-image-v1', 'Journal image order differs')
        packer = 'agent_journal_stdio_packer'
    else:
        require(names == [business.ROLE_PROGRAMS[role]] and type(declaration['mode']) is int and (declaration['mode'] == stdio.ROLE_MODES[role]), 'business mode or image differs')
        packer = 'retained_read_stdio_packer'
    parts = [images[name] for name in names]
    require(all((type(raw) is bytes and 0 < len(raw) <= 1 << 20 for raw in parts)) and type(declaration['calls']) is list and (len(declaration['calls']) == len(parts)) and all((type(at) is int and 176 <= at <= len(prefix) - 4 and (prefix[at - 1] in (232, 233)) and (prefix[at:at + 4] == bytes(4)) for at in declaration['calls'])) and (len(set(declaration['calls'])) == len(parts)), 'complete business input or call hole differs')
    packet = struct.pack('<8s2Q', b'HIAJPK01', *map(len, parts)) + b''.join(parts) if role == stdio.JOURNAL_ROLE else struct.pack('<8sQ', b'HIAMCPK1', declaration['mode']) + parts[0]
    total = len(prefix) + sum(map(len, parts))
    require(total <= 1 << 20 and len(packet) <= 1 << 20, 'original business pack capacity exceeded')
    expected, image_offset = (bytearray(prefix), 0)
    struct.pack_into('<2Q', expected, 96, total, total)
    for hole, part in zip(declaration['calls'], parts):
        struct.pack_into('<i', expected, hole, len(prefix) + image_offset - hole - 4)
        image_offset += len(part)
    expected.extend(b''.join(parts))
    return (packer, packet, bytes(expected))

def retain_report(output, report, primary, errors):
    """Publication failure cannot replace an earlier execution or cleanup cause."""
    failures = list(errors)
    try:
        save(output / 'BUILD.json', canonical(report))
    except BaseException as exc:
        failures.append(('report-retention', exc))
    if failures:
        detail = '; '.join((stage + ': ' + repr(exc) for stage, exc in failures))
        if primary is not None:
            primary.add_note('Business component cleanup/source observations: ' + detail)
        else:
            raise admission.SourceRefused(detail) from failures[0][1]

def build(core_root, compiler, output):
    core_root, compiler, output = (Path(p).absolute() for p in (core_root, compiler, output))
    require(core_root == ROOT, 'business component requires its own current source tree')
    baseline, baseline_raw = current.load_manifest()
    before = current.capture_core(ROOT, baseline)
    compiler_raw = admission.read_regular(compiler, max_bytes=B3_BYTES)
    require(admission.pin(compiler_raw) == {'bytes': B3_BYTES, 'sha256': B3_SHA256} and before[B3_SOURCE] == B3_SOURCE_PIN, 'retained development B3 or current source differs')
    drivers = {name: admission.read_regular(_package_context.mapped_input(ROOT, name)) for name in DRIVERS}
    frozen = {name: admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}
    control_manifest, captured = capture_controls()
    source_reader = admission.read_regular(Path(admission.__file__))
    output.mkdir(mode=448)
    stages = NativeStages(compiler, compiler_raw, before['tools/hia_selfhost_child.py']['sha256'])
    report = {'schema': 'hepta.hia.declared-native-business-development-build.v1', 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'retained_B3': admission.pin(compiler_raw), 'fresh_cold_campaign': None, 'driver_sources': {n: admission.pin(b) for n, b in drivers.items()}, 'original_control_manifest': admission.pin(control_manifest), 'original_controls': {n: admission.pin(b) for n, b in captured.items()}, 'source_reader': admission.pin(source_reader), 'source_asts': {}, 'reference_store_scope': 'current-declared in-memory page semantics only', 'passed': False, 'phase': 'source-import-preflight', **{key: False for key in current.FALSE_BOUNDARIES}}
    primary, started = (None, time.monotonic())
    retained, compiled, executables, packets, images, entries = ({}, {}, {}, {}, {}, {})
    logs = []
    try:
        child = run_child(_package_context.current().forward_python([sys.executable, '-B', '-m', 'experiments.hia_native_worker_read_declared_v1.build_business', '--source-import-preflight']), output, 'source-import-preflight', 30)
        require(child.returncode == 0, 'complete business import preflight failed')
        imported = json.loads(child.stdout, object_pairs_hook=admission.unique_object)
        require(imported['passed'] is True and imported['source_after'] is True and (imported['native_target_entries'] == 0) and (imported['core'] == current.CORE) and (imported['catalog'] == current.CATALOG) and (imported['entry_modules'] == list(ENTRY_MODULES)) and (imported['original_tests_constructed'] == 23), 'business import result differs')
        report['source_import_preflight'] = imported
        report['phase'] = 'source-author'
        authored = output / 'authored'
        expected_path = output / 'expected-business-programs.json'
        expected_raw = canonical(PROGRAM_PINS)
        save(expected_path, expected_raw)
        retained[expected_path] = expected_raw
        child = run_child(_package_context.current().forward_python([sys.executable, '-B', '-m', 'experiments.hia_native_worker_read_declared_v1.current_business_author', '--core-source-root', str(ROOT), '--output', str(authored), '--expected-programs', str(expected_path)]), output, 'source-author', 90)
        require(child.returncode == 0, 'complete current business source author failed')
        author_raw = admission.read_regular(authored / 'REPORT.json')
        authored_report = json.loads(author_raw, object_pairs_hook=admission.unique_object)
        admit_author(authored_report, drivers, before)
        retained[authored / 'REPORT.json'] = author_raw
        report['source_author_report'] = admission.pin(author_raw)
        report['source_predecessor'] = schema_contract.SOURCE_REPLAY
        directory, targets = (output / 'native-stages', output / 'executables')
        directory.mkdir(mode=448)
        targets.mkdir(mode=448)
        report['phase'] = 'compile-complete-programs'
        for name, pin in PROGRAM_PINS.items():
            source_path = authored / (name + '.hepta')
            source = admission.read_regular(source_path)
            require(admission.pin(source) == {k: pin[k] for k in ('bytes', 'sha256')}, 'complete authored business source changed')
            retained[source_path] = source
            compiled[name], _ = stages.compile(directory, name, compiler, source)
            images[name] = stages.images[compiled[name]]
        from tools.qualify_hia_selfhost_cli import inspect_executable
        report['phase'] = 'pack-complete-executables'
        for role, declaration in authored_report['role_prefixes'].items():
            path = authored / 'prefixes' / (role + '.bin')
            prefix = admission.read_regular(path)
            retained[path] = prefix
            packer, packet, expected = packed_relation(role, prefix, declaration, images)
            packed, _ = stages.compile(directory, 'pack-' + role, compiled[packer], packet, output_extension='.elf')
            require(stages.images[packed] == expected, 'complete business ELF relation differs: ' + role)
            target = targets / role
            save(target, expected, 320)
            stages.retained[target] = expected
            packets[role] = (packer, packet)
            executables[role] = {'path': str(target), 'image': admission.pin(expected), 'prefix': declaration, 'inspection': inspect_executable(expected), 'complete_component_images': {n: admission.pin(images[n]) for n in declaration['images']}}
        require(len(stages.calls) == 15 and len(executables) == 8, 'business native stage inventory differs')
        report['phase'] = 'original-mapped-business-controls'
        mapped = {name: stages.native(compiled[name]) for name in PROGRAM_PINS}
        entries = {name: image._entry for name, image in mapped.items()}
        control_output = output / 'business-controls'
        control_output.mkdir(mode=448)
        log = controls.CallLog(control_output)
        logs.append(log)
        for name in business.PROGRAMS:
            mapped[name]._entry = controls.GuardedEntry(entries[name], name, log)
        reference = page_oracle(baseline, report['source_asts'])
        page, store, request = controls.recovered_suite(captured, mapped, log, reference, report['source_asts'])
        classes = (page, store, *controls.additional_controls(mapped, request))
        suite = unittest.TestSuite((unittest.defaultTestLoader.loadTestsFromTestCase(cls) for cls in classes))
        require(suite.countTestCases() == 23, 'original mapped business controls are incomplete')

        class ObservedResult(unittest.TextTestResult):

            def startTest(self, test):
                log.group = test.id()
                super().startTest(test)
        with (control_output / 'tests.log').open('x', encoding='utf-8') as stream:
            result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=ObservedResult).run(suite)
        report['mapped_business_controls'] = {'tests_run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped), 'expected_failures': len(result.expectedFailures), 'unexpected_successes': len(result.unexpectedSuccesses), 'native_calls': log.count, 'calls_by_program': dict(log.program_counts)}
        require(result.wasSuccessful() and result.testsRun == 23 and (not result.skipped) and (not result.expectedFailures) and (not result.unexpectedSuccesses) and (log.count == 692), 'original mapped business controls failed or changed call inventory')
        report['phase'] = 'original-stdio-controls'
        from experiments.hia_native_worker_read_recovery_v1.build_stdio import mapped_call, standalone_controls
        stdio_output = output / 'stdio-controls'
        stdio_output.mkdir(mode=448)
        log = controls.CallLog(stdio_output)
        logs.append(log)
        for name, image in mapped.items():
            image._entry = controls.GuardedEntry(entries[name], name, log)
        for role, (packer, packet) in packets.items():
            raw = stages.retained[Path(executables[role]['path'])]
            log.group = 'pack:' + role
            count, result, _ = mapped_call(mapped[packer], packet, len(raw))
            require(count == len(raw) and result == raw, 'original mapped packer differs from complete ELF')
            log.group = 'pack-small-output:' + role
            code, result, _ = mapped_call(mapped[packer], packet, len(raw) - 1, fill=167)
            require(code == 4294967294 and result == b'\xa7' * (len(raw) - 1), 'business small-output refusal changed bytes')
        for mode in (0, 1, 5, 6, 7, 18, 19, 20, 22, 26, 45, (1 << 64) - 1):
            log.group = 'closed-pack-mode:' + str(mode)
            code, result, _ = mapped_call(mapped['retained_read_stdio_packer'], struct.pack('<8sQ', b'HIAMCPK1', mode) + b'\x90', 64, fill=167)
            require(code == 4294967295 and result == b'\xa7' * 64, 'undeclared business pack mode accepted')
        for packet in (b'', b'HIAMCPK1' + bytes(8), b'badmagic' + struct.pack('<Q', 4) + b'\x90'):
            log.group = 'closed-pack-header'
            code, result, _ = mapped_call(mapped['retained_read_stdio_packer'], packet, 64, fill=167)
            require(code == 4294967295 and result == b'\xa7' * 64, 'invalid business pack header accepted')
        processes = standalone_controls(executables, mapped, log)
        report['stdio_controls'] = {'mapped_calls': log.count, 'process_calls': len(processes), 'process_records': processes}
        require(log.count == 43 and len(processes) == 27, 'original standalone business control inventory differs')
        report.update(passed=True, phase='completed', development_component_controls_passed=True)
    except BaseException as exc:
        primary = exc
        report.update(passed=False, error=traceback.format_exc())
        raise
    finally:
        errors = []
        try:
            stages.recheck()
            for path, raw in retained.items():
                require(admission.read_regular(path) == raw, 'retained business source changed')
            require(current.capture_core(ROOT, baseline) == before and current.load_manifest()[1] == baseline_raw, 'complete current business Core changed')
            require(capture_controls() == (control_manifest, captured) and admission.read_regular(Path(admission.__file__)) == source_reader, 'original business controls or bounded reader changed')
            for name, raw in drivers.items():
                require(admission.read_regular(_package_context.mapped_input(ROOT, name)) == raw, 'business driver changed: ' + name)
            report['loaded_repository_sources'] = imported_sources(baseline, frozen)
            report['source_after'] = True
        except BaseException as exc:
            errors.append(('source-recheck', exc))
            report['source_after'] = False
        for index, log in enumerate(logs):
            try:
                log.stream.close()
            except BaseException as exc:
                errors.append(('control-log-close-' + str(index), exc))
        try:
            stages.close()
            report['mappings_closed'] = True
        except BaseException as exc:
            errors.append(('mapping-close', exc))
            report['mappings_closed'] = False
        report.update(native_compile_or_pack_calls=len(stages.calls), native_calls=stages.calls, native_stage_attempts=stages.attempts, native_executables=executables, retained_control_calls=[log.count for log in logs], complete_core_source_files=len(before), complete_core_snapshot=admission.pin(canonical(before)), elapsed_seconds=time.monotonic() - started, cleanup_errors=[{'stage': stage, 'error': repr(exc)} for stage, exc in errors])
        if errors:
            report['passed'] = False
        retain_report(output, report, primary, errors)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-import-preflight', action='store_true')
    parser.add_argument('--core-source-root', type=Path)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.source_import_preflight:
        require(args.core_source_root is args.compiler is args.output is None, 'source preflight has no native inputs')
        print(canonical(preflight()).decode(), end='')
        return
    require(args.core_source_root is not None and args.compiler is not None and (args.output is not None), 'complete business build inputs required')
    value = build(args.core_source_root, args.compiler, args.output)
    print(json.dumps({key: value[key] for key in ('passed', 'phase', 'native_compile_or_pack_calls', 'source_after', 'mappings_closed')}, sort_keys=True))
if __name__ == '__main__':
    main()
