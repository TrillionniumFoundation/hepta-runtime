"""Build the original sealed Read launcher in the exact current source domain.

The HIA capsule authority and packer are compiled by the declared B3. The
complete ELF is bound to that authority and the original Linux transport.
This component does not issue a capsule or qualify an installed Worker.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import ast
import importlib
import json
from pathlib import Path
import struct
import subprocess
import time
import traceback
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
from hia_native_worker_read_declared_v1 import current_profile as current
from hia_native_worker_read_declared_v1 import build_carrier as carrier
from experiments.hia_native_worker_read_recovery_v1.build_store import NativeStages, save, CAPACITY
from experiments.hia_native_worker_read_recovery_v1.compile_programs import B3_BYTES, B3_SHA256, B3_SOURCE, B3_SOURCE_PIN
ROOT, HERE = (_package_context.current().core_root, Path(__file__).resolve().parent)
RETAINED = carrier.RETAINED
HISTORICAL = carrier.HISTORICAL
PROFILE = 'declared-retained-read-launcher-development-v1'
MANIFEST_PIN = {'bytes': 3004, 'sha256': '6a0db4df3c0573688571addbb3d79ea93aa7a709e04b943e6a755bb2feb29c57'}
ORIGINAL_MANIFEST_PIN = {'bytes': 2871, 'sha256': 'dedcda7d8391550ecc4dc2cc169bdd7b42a6f11d7f208e6bff9a33dda631791e'}
PACKER = 'examples/hia_bootstrap/agent_read_launcher_packer.hepta'
AUTHORITY = 'examples/hia_bootstrap/worker_read_capsule.hepta'
ROLE_AUTHOR, ROLE_NAMES = (carrier.ROLE_AUTHOR, carrier.ROLE_NAMES)
HISTORICAL_CORE = carrier.HISTORICAL_CORE
PLATFORM = {'bytes': 6192, 'sha256': '3f0463c32d607c007e3367662f0f813df604bf95ae5dd3aadf1dfa90edf3f8b2'}
OUTER_ARGV = ('launcher', 'absolute_state_root', 'absolute_release_root', 'absolute_capsule_path', 'lowercase_capsule_sha256')
HEADER_SIZE, MAGIC = (176, b'HIARLK01')
DRIVERS = ('build_current_launcher.py', 'LAUNCHER_SOURCE_PINS.json')
EXTENSIONS = tuple(sorted(set(carrier.EXTENSIONS) | {'experiments/hia_native_worker_read_declared_v1/' + name for name in DRIVERS} | {'experiments/hia_native_worker_read_recovery_v1/LAUNCHER_SOURCE_PINS.json'}))
ENTRY_MODULES = (*carrier.ENTRY_MODULES, 'hia_native_worker_read_declared_v1.build_current_launcher')
FALSE_BOUNDARIES = current.FALSE_BOUNDARIES
require, canonical = (current.require, current.canonical)

def load_inputs():
    raw = admission.read_regular(_package_context.package_input(HERE, 'LAUNCHER_SOURCE_PINS.json'))
    require(admission.pin(raw) == MANIFEST_PIN, 'launcher source manifest bytes differ')
    value = json.loads(raw, object_pairs_hook=admission.unique_object)
    require(canonical(value) == raw and value.get('schema') == 'hepta.hia.declared-retained-launcher-sources.v1' and (value.get('profile') == PROFILE) and (value.get('core') == current.CORE) and (value.get('catalog') == current.CATALOG) and (value.get('historical') == HISTORICAL_CORE) and (set(value.get('retained_files', {})) == {PACKER, AUTHORITY, ROLE_AUTHOR}) and (value.get('platform') == PLATFORM) and (value.get('outer_argv') == list(OUTER_ARGV)) and (value.get('role_names') == list(ROLE_NAMES)) and (value.get('historical_receipts_consumed') is False) and (value.get('historical_full_worker_authority_selected') is False) and all((value.get(key) is False for key in FALSE_BOUNDARIES)), 'launcher source, capability inventory or ABI differs')
    prior_raw = admission.read_regular(RETAINED / 'LAUNCHER_SOURCE_PINS.json')
    require(admission.pin(prior_raw) == ORIGINAL_MANIFEST_PIN and value.get('retained_template_manifest') == ORIGINAL_MANIFEST_PIN, 'original launcher template manifest changed')
    prior = json.loads(prior_raw, object_pairs_hook=admission.unique_object)
    require(all((value[field] == prior[field] for field in ('historical', 'retained_files', 'original_programs', 'platform', 'outer_argv', 'role_names'))), 'current launcher replaced an original source or ABI binding')
    return (value, raw)

def capture_source_inputs():
    """Capture the complete original plan inputs without semantic reuse."""
    manifest, raw = load_inputs()
    sources = {name: admission.capture(HISTORICAL, name, pin) for name, pin in manifest['retained_files'].items()}
    tree = ast.parse(sources[ROLE_AUTHOR])
    nodes = [node.value for node in tree.body if isinstance(node, ast.Assign) and any((isinstance(target, ast.Name) and target.id == 'ROLES' for target in node.targets))]
    require(len(nodes) == 1 and ast.literal_eval(nodes[0]) == ROLE_NAMES, 'launcher private descriptor order differs')
    return (manifest, raw, sources)

def source_plan():
    from hepta.hia_agent_assembly import assemble_program
    manifest, raw, sources = capture_source_inputs()
    programs = {}
    for name in (PACKER, AUTHORITY):
        program = assemble_program(sources[name])
        data = program.as_dict()
        shape = {'schema': data['schema'], 'functions': len(data['functions']), 'blocks': sum((len(fn['blocks']) for fn in data['functions'])), 'max_function_blocks': max((len(fn['blocks']) for fn in data['functions'])), 'canonical_core_sha256': program.sha256}
        require(0 < shape['functions'] <= 128 and 0 < shape['blocks'] <= 1536, 'original compiler capacity exceeded')
        programs[name] = shape
    require(programs == manifest['original_programs'], 'original launcher canonical Core differs')
    return (manifest, raw, sources, programs)

def entry_modules():
    modules = {name: importlib.import_module(name) for name in ENTRY_MODULES}
    for name, module in modules.items():
        require(getattr(module, '__file__', None) == str(_package_context.mapped_input(ROOT, (_package_context.current().module_source(name) if name == _package_context.current().module_prefix or name.startswith(_package_context.current().module_prefix + '.') else name.replace('.', '/') + '.py'))), 'launcher public entry came from a different source: ' + name)
    require(modules['tools.qualify_hia_selfhost'].NATIVE_OBSERVER is None, 'original fixed observer required')
    return modules

def preflight():
    baseline, baseline_raw = current.load_manifest()
    before, plan = (current.capture_core(ROOT, baseline), source_plan())
    frozen = {name: admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}
    entry_modules()
    loaded = carrier.imported_sources(baseline, frozen)
    require(current.capture_core(ROOT, baseline) == before and current.load_manifest()[1] == baseline_raw and (source_plan() == plan), 'complete current/retained launcher source changed')
    for name, pin in frozen.items():
        require(admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) == pin, 'launcher extension changed')
    return {'schema': 'hepta.hia.declared-launcher-import-preflight.v1', 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'historical': HISTORICAL_CORE, 'complete_core_source_files': len(before), 'retained_source_files': len(plan[2]), 'retained_source_manifest': admission.pin(plan[1]), 'programs': plan[3], 'platform': PLATFORM, 'outer_argv': list(OUTER_ARGV), 'role_names': list(ROLE_NAMES), 'entry_modules': list(ENTRY_MODULES), 'loaded_repository_sources': loaded, 'native_target_entries': 0, 'passed': True, 'source_after': True, **{key: False for key in FALSE_BOUNDARIES}}

def pack_frame(authority):
    require(type(authority) is bytes and 0 < len(authority) <= CAPACITY - HEADER_SIZE - PLATFORM['bytes'], 'authority must fit the original bounded native output')
    return MAGIC + authority

def verify_launcher(binary, authority):
    from tools.hia_native_adapter_binding import elf_header
    from tools.qualify_hia_selfhost_cli import inspect_executable
    pack_frame(authority)
    require(type(binary) is bytes and len(binary) == HEADER_SIZE + PLATFORM['bytes'] + len(authority), 'launcher full extent differs from its compiled authority')
    header = bytearray(elf_header())
    require(len(header) == HEADER_SIZE, 'launcher canonical ELF header changed')
    struct.pack_into('<2Q', header, 96, len(binary), len(binary))
    require(binary[:HEADER_SIZE] == header and admission.pin(binary[HEADER_SIZE:HEADER_SIZE + PLATFORM['bytes']]) == PLATFORM and (binary[HEADER_SIZE + PLATFORM['bytes']:] == authority), 'launcher header, platform or complete authority differs')
    return inspect_executable(binary)

def startup_cases():
    paths = ['/unopened-state', '/unopened-release', '/unopened-capsule']
    configuration = b'native read launcher configuration\n'
    return (('missing-arguments', [], configuration), ('relative-state', ['relative', *paths[1:], '0' * 64], configuration), ('relative-release', [paths[0], 'relative', paths[2], '0' * 64], configuration), ('relative-capsule', [*paths[:2], 'relative', '0' * 64], configuration), ('short-capsule-pin', [*paths, '0' * 63], b'short capsule pin\n'), ('long-capsule-pin', [*paths, '0' * 65], b'long capsule pin\n'), ('uppercase-capsule-pin', [*paths, 'A' * 64], b'capsule pin must be lowercase SHA-256\n'))

def startup_refusals(executable, output):
    """Observe the seven original launcher configuration refusals through the real ELF."""
    output.mkdir(mode=448)
    cases = tuple(((label, arguments, b'{}', diagnostic) for label, arguments, diagnostic in startup_cases()))
    records = []
    for label, arguments, body, diagnostic in cases:
        request = {'args': [str(executable), *arguments], 'input': admission.pin(body), 'timeout_seconds': 3, 'environment': {'PATH': ''}}
        save(output / (label + '.request.json'), canonical(request))
        save(output / (label + '.input.bin'), body)
        primary, stdout, stderr = (None, b'', b'')
        record = {**request, 'case': label, 'completed': False, 'timed_out': False}
        try:
            result = subprocess.run(request['args'], input=body, capture_output=True, check=False, timeout=3, env={'PATH': ''}, cwd=output)
            stdout, stderr = (result.stdout, result.stderr)
            record.update(completed=True, returncode=result.returncode)
            require(result.returncode == 4 and stdout == b'' and (stderr == diagnostic), 'launcher original entry refusal differs: ' + label)
        except subprocess.TimeoutExpired as exc:
            primary, stdout, stderr = (exc, exc.stdout or b'', exc.stderr or b'')
            record.update(timed_out=True, error=repr(exc))
            raise
        except BaseException as exc:
            primary = exc
            record['error'] = repr(exc)
            raise
        finally:
            errors = []
            record.update(stdout=admission.pin(stdout), stderr=admission.pin(stderr))
            for suffix, raw in (('.stdout.bin', stdout), ('.stderr.bin', stderr)):
                try:
                    save(output / (label + suffix), raw)
                except BaseException as exc:
                    errors.append((suffix, exc))
            record['retention_errors'] = [{'stage': stage, 'error': repr(exc)} for stage, exc in errors]
            try:
                save(output / (label + '.json'), canonical(record))
            except BaseException as exc:
                errors.append(('record', exc))
            records.append(record)
            if errors:
                detail = '; '.join((stage + ': ' + repr(exc) for stage, exc in errors))
                if primary is not None:
                    primary.add_note('Launcher process evidence: ' + detail)
                else:
                    raise admission.SourceRefused(detail) from errors[0][1]
    return records

def build(core_root, compiler, output):
    core_root, compiler, output = (Path(p).absolute() for p in (core_root, compiler, output))
    require(core_root == ROOT, 'launcher requires its own complete current source tree')
    baseline, baseline_raw = current.load_manifest()
    before, plan = (current.capture_core(ROOT, baseline), source_plan())
    manifest, manifest_raw, sources, programs = plan
    compiler_raw = admission.read_regular(compiler, max_bytes=B3_BYTES)
    require(admission.pin(compiler_raw) == {'bytes': B3_BYTES, 'sha256': B3_SHA256} and before[B3_SOURCE] == B3_SOURCE_PIN, 'retained B3 or current source differs')
    frozen = {name: admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}
    source_preflight = preflight()
    output.mkdir(mode=448)
    stages = NativeStages(compiler, compiler_raw, before['tools/hia_selfhost_child.py']['sha256'])
    report = {'schema': 'hepta.hia.declared-native-launcher-development-build.v1', 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'historical': HISTORICAL_CORE, 'source_manifest': admission.pin(manifest_raw), 'retained_B3': admission.pin(compiler_raw), 'fresh_cold_campaign': None, 'driver_sources': frozen, 'programs': programs, 'retained_source_files': {name: admission.pin(raw) for name, raw in sources.items()}, 'role_names': list(ROLE_NAMES), 'platform': PLATFORM, 'outer_argv': list(OUTER_ARGV), 'source_import_preflight': source_preflight, 'original_cold_builder_called': False, 'capsule_issued': False, 'complete_role_set_loaded': False, 'phase': 'source-import-preflight', 'passed': False, **{key: False for key in FALSE_BOUNDARIES}}
    started, primary, retained = (time.monotonic(), None, {})
    try:
        directory = output / 'native-stages'
        directory.mkdir(mode=448)
        report['phase'] = 'native-authority-and-packer'
        authority, _ = stages.compile(directory, 'read-capsule-authority', compiler, sources[AUTHORITY])
        packer, _ = stages.compile(directory, 'read-launcher-packer', compiler, sources[PACKER])
        frame = pack_frame(stages.images[authority])
        packed, _ = stages.compile(directory, 'read-launcher-pack', packer, frame, output_extension='.elf')
        binary = stages.images[packed]
        inspection = verify_launcher(binary, stages.images[authority])
        require(len(stages.calls) == 3, 'complete launcher stage inventory differs')
        executable = output / 'hia-agent-read-launcher'
        save(executable, binary, 320)
        retained[executable] = binary
        report.update(executable={'path': str(executable), **admission.pin(binary)}, authority=admission.pin(stages.images[authority]), inspection=inspection, full_elf_and_compiled_authority_checked=True)
        report['phase'] = 'bounded-native-packer-refusals'
        refusals = output / 'packer-refusals'
        refusals.mkdir(mode=448)
        cases = [('empty', b'', CAPACITY, 4294967295), ('short-magic', MAGIC[:-1], CAPACITY, 4294967295), ('missing-authority', MAGIC, CAPACITY, 4294967295), ('wrong-magic', b'X' + frame[1:], CAPACITY, 4294967295), ('small-output', frame, 1, 4294967294)]
        report['packer_refusals'] = [carrier.negative_call(stages, refusals, label, packer, raw, capacity, expected) for label, raw, capacity, expected in cases]
        report['phase'] = 'actual-entry-refusals'
        report['startup_refusals'] = startup_refusals(executable, output / 'startup-refusals')
        require(len(report['packer_refusals']) == 5 and len(report['startup_refusals']) == 7, 'launcher finite control inventory differs')
        report.update(passed=True, phase='completed')
    except BaseException as exc:
        primary = exc
        report.update(passed=False, error=traceback.format_exc())
        raise
    finally:
        failures = []
        try:
            stages.recheck()
            require(current.capture_core(ROOT, baseline) == before and current.load_manifest()[1] == baseline_raw and (source_plan() == plan), 'complete current/retained launcher source changed')
            for name, pin in frozen.items():
                require(admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) == pin, 'launcher extension changed')
            for path, raw in retained.items():
                require(admission.read_regular(path) == raw, 'launcher executable changed')
            entry_modules()
            report['loaded_repository_sources'] = carrier.imported_sources(baseline, frozen)
            report['source_after'] = True
        except BaseException as exc:
            report['source_after'] = False
            failures.append(('source-recheck', exc))
        try:
            stages.close()
            report['mappings_closed'] = True
        except BaseException as exc:
            report['mappings_closed'] = False
            failures.append(('mapping-close', exc))
        report.update(native_compile_or_pack_calls=len(stages.calls), native_calls=stages.calls, native_stage_attempts=stages.attempts, complete_core_source_files=len(before), complete_core_snapshot=admission.pin(canonical(before)), elapsed_seconds=time.monotonic() - started, cleanup_errors=[{'stage': stage, 'error': repr(exc)} for stage, exc in failures])
        if failures:
            report['passed'] = False
        try:
            save(output / 'BUILD.json', canonical(report))
        except BaseException as exc:
            failures.append(('report-retention', exc))
        if failures:
            detail = '; '.join((stage + ': ' + repr(exc) for stage, exc in failures))
            if primary is not None:
                primary.add_note('Launcher cleanup/source observations: ' + detail)
            else:
                raise admission.SourceRefused(detail) from failures[0][1]
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-import-preflight', action='store_true')
    for name in ('core-source-root', 'compiler', 'output'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.source_import_preflight:
        require(args.core_source_root is args.compiler is args.output is None, 'preflight has no native inputs')
        print(canonical(preflight()).decode(), end='')
        return
    require(args.core_source_root is not None and args.compiler is not None and (args.output is not None), 'all current launcher build inputs required')
    result = build(args.core_source_root, args.compiler, args.output)
    print(json.dumps({k: result[k] for k in ('passed', 'phase', 'native_compile_or_pack_calls', 'source_after', 'mappings_closed')}, sort_keys=True))
if __name__ == '__main__':
    main()
