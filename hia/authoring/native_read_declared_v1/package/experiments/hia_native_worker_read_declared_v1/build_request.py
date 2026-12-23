"""Build eight current native request roles from a retained development B3.

Each compiler and packer call uses the original bounded selfhost transport.
The full ELF is compared with its captured template and actual complete flat
image. Original terminal controls and explicit role controls are components,
not an installed Worker or a public provider selection.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
import traceback
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
from experiments.hia_native_worker_read_declared_v1 import current_profile as profile
from experiments.hia_native_worker_read_declared_v1 import schema_contract, refresh_sources
from experiments.hia_native_worker_read_declared_v1 import current_request_author as author
from experiments.hia_native_worker_read_recovery_v1.build_store import NativeStages, save
from experiments.hia_native_worker_read_recovery_v1.compile_programs import B3_BYTES, B3_SHA256, B3_SOURCE, B3_SOURCE_PIN
HERE = Path(__file__).resolve().parent
require = profile.require
canonical = profile.canonical
RETAINED = _package_context.current().core_root / 'experiments' / 'hia_native_worker_read_recovery_v1'
BUILD_PROFILE = 'declared-native-read-request-development-v1'
DRIVERS = {**{name: _package_context.package_input(HERE, name) for name in ('__init__.py', 'build_request.py', 'request_imports.py', 'request_controls.py', 'current_request_author.py', 'CURRENT_REQUEST_SOURCE_PINS.json', 'current_profile.py', 'CURRENT_CORE_PINS.json', 'schema_modules.py', 'schema_contract.py', 'GENERATED_PROGRAMS.json', 'refresh_sources.py', 'current_business_author.py', 'RETAINED_SOURCE_PINS.json')}, **{'retained/' + name: RETAINED / name for name in ('__init__.py', 'request_controls.py', 'REQUEST_CONTROL_PINS.json', 'current_profile.py', 'CURRENT_CORE_PINS.json', 'request_author.py', 'REQUEST_SOURCE_PINS.json', 'current_author.py', 'build_store.py', 'build_stdio.py', 'compile_programs.py', 'qualify_components.py', 'stdio_author.py')}}
CONTROL_FILES = ('hepta/hia_scalar_reference_native.py', 'hepta/hia_worker_request_native.py', 'tests/test_hia_worker_terminal_runtime.py')
PROGRAM_PINS = schema_contract.load()['request_programs']

def capture_controls():
    raw = admission.read_regular(RETAINED / 'REQUEST_CONTROL_PINS.json')
    manifest = json.loads(raw, object_pairs_hook=admission.unique_object)
    require(canonical(manifest) == raw and manifest.get('schema') == 'hepta.hia.retained-request-controls.v1' and (manifest.get('historical') == {'commit': admission.HISTORICAL_COMMIT, 'tree': admission.HISTORICAL_TREE}) and (tuple(manifest.get('files', {})) == CONTROL_FILES) and (manifest.get('original_terminal_function') == 'check') and (manifest.get('installed_worker_qualified') is False), 'original terminal control inventory differs')
    return {name: admission.capture(RETAINED / 'controls', name, pin) for name, pin in manifest['files'].items()}

def admit_author(report, drivers):
    require(type(report) is dict and report.get('schema') == 'hepta.hia.current-native-read-request-author-replay.v2' and (report.get('status') == 'DECLARED_NATIVE_REQUEST_SOURCES_REPRODUCED') and (report.get('profile') == profile.PROFILE) and (report.get('core') == profile.CORE) and (report.get('catalog') == profile.CATALOG) and (type(report.get('complete_core_source_files')) is int) and (report['complete_core_source_files'] == profile.FILES) and (type(report.get('native_target_entries')) is int) and (report['native_target_entries'] == 0) and (report.get('driver') == admission.pin(drivers['current_request_author.py'])) and (report.get('source_manifest') == admission.pin(drivers['CURRENT_REQUEST_SOURCE_PINS.json'])) and (report.get('role_programs') == author.ROLE_PROGRAMS) and (report.get('role_modes') == author.ROLE_MODES) and (set(report.get('role_prefixes', {})) == set(author.ROLE_PROGRAMS)) and (report.get('programs') == PROGRAM_PINS) and (report.get('current_mcp_author_source_count') == 220) and (report.get('current_public_tool_count') == 12) and all((report.get(key) is False for key in profile.FALSE_BOUNDARIES)), 'current request author relation differs')
    relation = report.get('schema_source_relation', {})
    require(relation.get('catalog') == profile.CATALOG and relation.get('all_current_callers') == 12 and (relation.get('fixture_relabelled') is False) and (relation.get('native_relationship_qualified') is False), 'current schema was replaced by a legacy fixture qualification')

def packed_relation(role, prefix, declaration, image):
    require(role in author.ROLE_PROGRAMS and type(image) is bytes and (0 < len(image) <= 1 << 20) and (admission.pin(prefix) == {key: declaration[key] for key in ('bytes', 'sha256')}) and (declaration.get('image') == author.ROLE_PROGRAMS[role]), 'request role prefix or complete input image differs')
    if role == 'hia-worker-admit':
        require(declaration.get('magic') == 'HIAWRF01' and declaration.get('packer') == 'worker_request_filter_packer', 'request admission packer differs')
        packet = struct.pack('<8sQ', b'HIAWRF01', len(image)) + image
        instruction = 232
    else:
        mode = author.ROLE_MODES[role]
        require(type(declaration.get('mode')) is int and declaration['mode'] == mode and (declaration.get('packer') == 'retained_request_stdio_packer'), 'request stdio mode differs')
        packet = struct.pack('<8sQ', b'HIAMCPK1', mode) + image
        instruction = 233 if mode == 5 else 232
    prefix, hole = author.validate_prefix(prefix, (declaration['call'],), instruction=instruction)
    total = len(prefix) + len(image)
    require(total <= 1 << 20, 'complete request ELF exceeds original output capacity')
    expected = bytearray(prefix)
    struct.pack_into('<2Q', expected, 96, total, total)
    struct.pack_into('<i', expected, hole, len(prefix) - hole - 4)
    expected.extend(image)
    return (packet, bytes(expected))

def author_process(core_root, authored, output, report):
    """Retain both original streams even when the fixed author process fails."""
    argv = _package_context.current().forward_python([sys.executable, '-B', '-m', 'experiments.hia_native_worker_read_declared_v1.current_request_author', '--core-source-root', str(core_root), '--output', str(authored)])
    stdout, stderr, primary = (b'', b'', None)
    try:
        temporary_root = output / 'source-author-temporary'
        temporary_root.mkdir(mode=448)
        report['source_author_temporary_root'] = str(temporary_root)
        child = subprocess.run(argv, cwd=core_root, env={'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1', 'TMPDIR': str(temporary_root)}, capture_output=True, timeout=90, check=False)
        stdout, stderr = (child.stdout, child.stderr)
        report['source_author_returncode'] = child.returncode
        require(child.returncode == 0, 'current request source author failed')
        return child
    except BaseException as exc:
        primary = exc
        if isinstance(exc, subprocess.TimeoutExpired):
            stdout, stderr = (exc.stdout or b'', exc.stderr or b'')
        raise
    finally:
        failures = []
        for name, raw in (('stdout', stdout), ('stderr', stderr)):
            try:
                require(type(raw) is bytes, 'original source author stream is not bytes')
                save(output / ('source-author.' + name), raw)
            except BaseException as exc:
                failures.append((name, exc))
        if failures:
            detail = '; '.join((name + ': ' + repr(exc) for name, exc in failures))
            if primary is not None:
                primary.add_note('Request source-author stream retention: ' + detail)
            else:
                raise admission.SourceRefused(detail) from failures[0][1]

def build(core_root, compiler, output):
    core_root, compiler, output = (Path(p).absolute() for p in (core_root, compiler, output))
    from experiments.hia_native_worker_read_declared_v1 import schema_modules
    require(core_root == schema_modules.ROOT, 'current request builder requires its own exact source root')
    baseline, baseline_raw = profile.load_manifest()
    before = profile.capture_core(core_root, baseline)
    source_inputs = refresh_sources.input_snapshot()
    compiler_raw = admission.read_regular(compiler, max_bytes=B3_BYTES)
    require(admission.pin(compiler_raw) == {'bytes': B3_BYTES, 'sha256': B3_SHA256}, 'retained development B3 differs')
    compiler_source = admission.capture(core_root, B3_SOURCE, baseline['core_files'][B3_SOURCE])
    require(admission.pin(compiler_source) == B3_SOURCE_PIN, 'current B3 source differs')
    drivers = {name: admission.read_regular(path) for name, path in DRIVERS.items()}
    controls = capture_controls()
    runner = admission.capture(core_root, 'tools/hia_selfhost_child.py', baseline['core_files']['tools/hia_selfhost_child.py'])
    source_reader = admission.read_regular(Path(admission.__file__))
    output.mkdir(mode=448)
    stages = NativeStages(compiler, compiler_raw, admission.pin(runner)['sha256'])
    report = {'schema': 'hepta.hia.current-native-read-request-development-build.v1', 'profile': BUILD_PROFILE, 'core': profile.CORE, 'catalog': profile.CATALOG, 'retained_B3': admission.pin(compiler_raw), 'retained_B3_source': admission.pin(compiler_source), 'fresh_cold_campaign': None, 'source_replay': schema_contract.SOURCE_REPLAY, 'current_and_retained_source_snapshot': admission.pin(canonical(source_inputs)), 'driver_sources': {n: admission.pin(b) for n, b in drivers.items()}, 'original_controls': {n: admission.pin(b) for n, b in controls.items()}, 'source_reader': admission.pin(source_reader), 'passed': False, 'phase': 'source-author', **{key: False for key in profile.FALSE_BOUNDARIES}}
    started = time.monotonic()
    primary = None
    retained = {}
    log = None
    executables, compiled, packets = ({}, {}, {})
    schema_records = {}
    try:
        from experiments.hia_native_worker_read_declared_v1 import request_imports
        report['phase'] = 'source-import-preflight'
        report['source_import_preflight'] = request_imports.run_preflight(baseline, controls, output)
        authored = output / 'authored'
        child = author_process(core_root, authored, output, report)
        author_raw = admission.read_regular(authored / 'REPORT.json')
        author_report = json.loads(author_raw, object_pairs_hook=admission.unique_object)
        admit_author(author_report, drivers)
        report['source_author_report'] = admission.pin(author_raw)
        retained[authored / 'REPORT.json'] = author_raw
        directory, targets = (output / 'native-stages', output / 'executables')
        directory.mkdir(mode=448)
        targets.mkdir(mode=448)
        report['phase'] = 'compile-complete-programs'
        module_output = output / 'schema-modules'
        bridge, module_owners = schema_modules.prepare_owners(module_output, compiler, stages, baseline)
        report['schema_module_owners'] = module_owners
        for name in author.PROGRAMS:
            path = authored / (name + '.hepta')
            source = admission.read_regular(path)
            expected = {key: author_report['programs'][name][key] for key in ('bytes', 'sha256')}
            require(admission.pin(source) == expected, 'current authored source changed')
            if name in schema_modules.SCHEMAS:
                schema_records[name] = {}
                compiled[name] = schema_modules.build_schema(module_output, name, source, bridge, stages, schema_records[name])
            else:
                compiled[name], _ = stages.compile(directory, name, compiler, source)
            retained[path] = source
        report['phase'] = 'pack-complete-executables'
        from tools.qualify_hia_selfhost_cli import inspect_executable
        for role in author.ROLE_PROGRAMS:
            declaration = author_report['role_prefixes'][role]
            prefix_path = authored / 'prefixes' / (role + '.bin')
            prefix = admission.read_regular(prefix_path)
            retained[prefix_path] = prefix
            body = stages.images[compiled[author.ROLE_PROGRAMS[role]]]
            packet, expected = packed_relation(role, prefix, declaration, body)
            path, _ = stages.compile(directory, 'pack-' + role, compiled[declaration['packer']], packet, output_extension='.elf')
            raw = stages.images[path]
            require(raw == expected, 'complete native request ELF relation differs: ' + role)
            inspection = inspect_executable(raw)
            target = targets / role
            save(target, raw, 320)
            stages.retained[target] = raw
            packets[role] = packet
            executables[role] = {'path': str(target), 'image': admission.pin(raw), 'program': author.ROLE_PROGRAMS[role], 'flat_image': admission.pin(body), 'prefix': declaration, 'inspection': inspection}
        require(len(stages.calls) == 18 and set(schema_records) == set(schema_modules.SCHEMAS) and all((row.get('passed') is True and row.get('native_calls') == 10 for row in schema_records.values())), 'current request compile/module/pack inventory differs')
        report['native_executables'] = executables
        report['phase'] = 'bounded-native-controls'
        from experiments.hia_native_worker_read_recovery_v1.qualify_components import CallLog, GuardedEntry
        from experiments.hia_native_worker_read_recovery_v1.build_stdio import mapped_call
        from experiments.hia_native_worker_read_declared_v1 import request_controls
        log = CallLog(output)
        packers = {}
        for name in ('retained_request_stdio_packer', 'worker_request_filter_packer'):
            image = stages.native(compiled[name])
            image._entry = GuardedEntry(image._entry, name, log)
            packers[name] = image
        for role, item in executables.items():
            log.group = 'complete-small-output-refusal:' + role
            capacity = item['image']['bytes'] - 1
            code, raw, _ = mapped_call(packers[item['prefix']['packer']], packets[role], capacity, fill=167)
            require(code == 4294967294 and raw == b'\xa7' * capacity, 'request packer small-output refusal changed output')
        for mode in (0, 1, 22, (1 << 64) - 1):
            log.group = 'closed-request-mode:' + str(mode)
            code, raw, _ = mapped_call(packers['retained_request_stdio_packer'], struct.pack('<8sQ', b'HIAMCPK1', mode) + b'\x90', 64, fill=167)
            require(code == 4294967295 and raw == b'\xa7' * 64, 'outside request mode was accepted')
        for packet in (b'', b'HIAMCPK1' + bytes(8), b'badmagic' + struct.pack('<Q', 5) + b'\x90'):
            log.group = 'closed-request-header'
            code, raw, _ = mapped_call(packers['retained_request_stdio_packer'], packet, 64, fill=167)
            require(code == 4294967295 and raw == b'\xa7' * 64, 'invalid request pack header accepted')
        report['role_controls'] = request_controls.role_controls(executables, log, profile.CATALOG)
        report['original_terminal_controls'] = request_controls.original_terminal_controls(executables['hia-worker-terminal'], controls, output / 'original-terminal')
        report.update(passed=True, phase='completed', development_component_controls_passed=True)
    except BaseException as exc:
        primary = exc
        report.update(passed=False, error=traceback.format_exc())
        raise
    finally:
        failures = []
        try:
            stages.recheck()
            schema_modules.recheck_components(output / 'schema-modules', schema_records)
            for path, raw in retained.items():
                require(admission.read_regular(path) == raw, 'retained request source/output changed')
            require(profile.capture_core(core_root, baseline) == before, 'complete current Core changed')
            require(refresh_sources.input_snapshot() == source_inputs, 'current and retained source inputs changed')
            require(profile.load_manifest()[1] == baseline_raw, 'current Core manifest changed')
            require(capture_controls() == controls, 'original terminal controls changed')
            require(admission.read_regular(Path(admission.__file__)) == source_reader, 'bounded source reader changed')
            for name, raw in drivers.items():
                require(admission.read_regular(DRIVERS[name]) == raw, 'request driver changed: ' + name)
            report['source_after'] = True
        except BaseException as exc:
            failures.append(('source-recheck', exc))
            report['source_after'] = False
        if log is not None:
            report['mapped_packer_negative_calls'] = log.count
            try:
                log.stream.close()
            except BaseException as exc:
                failures.append(('log-close', exc))
        try:
            stages.close()
            report['mappings_closed'] = True
        except BaseException as exc:
            report['mappings_closed'] = False
            failures.append(('mapping-close', exc))
        report.update(native_compile_or_pack_calls=len(stages.calls), native_calls=stages.calls, schema_modules=schema_records, native_module_owner_calls=sum((row.get('native_calls', 0) for row in schema_records.values())), native_stage_attempts=stages.attempts, native_executables=executables, complete_core_source_files=len(before), complete_core_snapshot=admission.pin(canonical(before)), elapsed_seconds=time.monotonic() - started, cleanup_errors=[{'stage': name, 'error': repr(exc)} for name, exc in failures])
        if failures:
            report['passed'] = False
        try:
            save(output / 'BUILD.json', canonical(report))
        except BaseException as exc:
            failures.append(('report-retention', exc))
            report['passed'] = False
            report['cleanup_errors'] = [{'stage': name, 'error': repr(error)} for name, error in failures]
        if failures:
            detail = '; '.join((name + ': ' + repr(exc) for name, exc in failures))
            if primary is not None:
                primary.add_note('Request component cleanup/source observations: ' + detail)
            else:
                raise admission.SourceRefused(detail) from failures[0][1]
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-source-root', required=True, type=Path)
    parser.add_argument('--compiler', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    report = build(args.core_source_root, args.compiler, args.output)
    print(json.dumps({'passed': report['passed'], 'core': profile.CORE, 'native_compile_or_pack_calls': report['native_compile_or_pack_calls'], 'whole_worker_release_qualified': False}, sort_keys=True))
if __name__ == '__main__':
    main()
