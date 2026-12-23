"""Source-only preflight for every fixed current request-role load path.

The child imports actual production helpers in a fresh interpreter, including
the original late terminal sealing dependency. All imported repository files
must belong to the exact current Core or this closed, frozen extension set.
No generated HIA image is loaded or executed by this preflight.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import importlib
import json
from pathlib import Path
import subprocess
import sys
ROOT = _package_context.current().core_root
if __package__ in (None, ''):
    sys.path.insert(0, str(ROOT))
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
from experiments.hia_native_worker_read_declared_v1 import current_profile as current
SCHEMA = 'hepta.hia.current-request-import-preflight.v1'
PREFIX = 'experiments/hia_native_worker_read_declared_v1/'
RETAINED_PREFIX = 'experiments/hia_native_worker_read_recovery_v1/'
EXTENSIONS = tuple((PREFIX + name for name in ('__init__.py', 'build_request.py', 'request_imports.py', 'request_controls.py', 'current_profile.py', 'CURRENT_CORE_PINS.json', 'current_request_author.py', 'CURRENT_REQUEST_SOURCE_PINS.json', 'schema_modules.py', 'schema_contract.py', 'GENERATED_PROGRAMS.json', 'refresh_sources.py', 'current_business_author.py', 'RETAINED_SOURCE_PINS.json'))) + tuple((RETAINED_PREFIX + name for name in ('__init__.py', 'request_controls.py', 'REQUEST_CONTROL_PINS.json', 'current_profile.py', 'CURRENT_CORE_PINS.json', 'request_author.py', 'REQUEST_SOURCE_PINS.json', 'current_author.py', 'build_store.py', 'build_stdio.py', 'compile_programs.py', 'qualify_components.py', 'stdio_author.py'))) + ('experiments/hia_native_worker_release_recovery_v1/__init__.py', 'experiments/hia_native_worker_release_recovery_v1/source_admission.py')
ENTRY_MODULES = ('experiments.hia_native_worker_read_declared_v1.build_request', 'experiments.hia_native_worker_read_declared_v1.current_request_author', 'experiments.hia_native_worker_read_declared_v1.request_controls', 'experiments.hia_native_worker_read_recovery_v1.build_stdio', 'experiments.hia_native_worker_read_recovery_v1.build_store', 'experiments.hia_native_worker_read_recovery_v1.compile_programs', 'experiments.hia_native_worker_read_recovery_v1.qualify_components', 'experiments.hia_native_worker_read_declared_v1.schema_modules', 'experiments.hia_compiler_modules_v5_workspace.owned_native', 'experiments.hia_word64_consumers.word64_partition_binding', 'hepta.hia_agent_contract', 'hepta.hia_agent_assembly', 'hepta.hia_json_preflight_native', 'hepta.hia_json_decode_native', 'tools.hia_selfhost_child', 'tools.hia_selfhost_process_owner', 'tools.qualify_hia_selfhost', 'tools.qualify_hia_selfhost_cli')
require, canonical = (current.require, current.canonical)

def extensions():
    return {name: admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}

def request(baseline, controls, directory):
    current.admit_manifest(baseline)
    return {'schema': SCHEMA, 'core': current.CORE, 'catalog': current.CATALOG, 'root': str(ROOT), 'directory': str(Path(directory).absolute()), 'current_manifest': admission.pin(current.load_manifest()[1]), 'extensions': extensions(), 'historical_controls': {name: admission.pin(raw) for name, raw in controls.items()}, 'native_target_entries': 0}

def admit_request(value, baseline, manifest_raw, frozen, controls):
    require(type(value) is dict and set(value) == {'schema', 'core', 'catalog', 'root', 'directory', 'current_manifest', 'extensions', 'historical_controls', 'native_target_entries'}, 'closed import preflight request required')
    current.admit_manifest(baseline)
    require(value['schema'] == SCHEMA and value['core'] == current.CORE and (value['catalog'] == current.CATALOG) and (value['root'] == str(ROOT)) and (type(value['directory']) is str) and Path(value['directory']).is_absolute() and (value['current_manifest'] == admission.pin(manifest_raw)) and (set(frozen) == set(EXTENSIONS)) and (value['extensions'] == frozen) and (value['historical_controls'] == {name: admission.pin(raw) for name, raw in controls.items()}) and (type(value['native_target_entries']) is int) and (value['native_target_entries'] == 0), 'captured request import inputs differ')

def check(value):
    """Import all fixed entries; bind real file origins before and after use."""
    baseline, manifest_raw = current.load_manifest()
    before = current.capture_core(ROOT, baseline)
    frozen = extensions()
    from experiments.hia_native_worker_read_declared_v1 import build_request as build
    controls = build.capture_controls()
    admit_request(value, baseline, manifest_raw, frozen, controls)
    modules = {name: importlib.import_module(name) for name in ENTRY_MODULES}
    require(callable(modules['tools.qualify_hia_selfhost'].compile_stage), 'original bounded compiler entry is absent')
    schema = modules['experiments.hia_native_worker_read_declared_v1.schema_modules']
    directory = Path(value['directory'])
    require(directory.is_dir() and directory.resolve(strict=True) == directory, 'private import preflight directory differs')
    native_directory = directory / 'schema-modules'
    require(not native_directory.exists() and (not native_directory.is_symlink()), 'native compilation directory already exists before source imports')
    preflight_directory = directory / 'source-import-module-workspace'
    policy, selection, observer, pipeline, products, transport = schema.dependencies(preflight_directory)
    require(callable(policy.completed_owner) and policy.completed_owner({}) is False and callable(selection.capture_file) and callable(observer.reconcile_mutable_files) and callable(pipeline._compile_with_owner_factory) and callable(products.reconcile_compiled_result), 'actual schema owner or reconciliation entry is absent')
    control = modules['experiments.hia_native_worker_read_declared_v1.request_controls']
    adapter, scalar = control.terminal_modules(controls)
    require(callable(adapter._standalone_admit) and callable(adapter._materialize_request) and callable(adapter._run_sealed) and callable(scalar.sealed_reference_bytes), 'actual terminal adapter entry is absent')
    loaded_before = schema.current_imports(baseline, frozen)
    require(len(build.author.ROLE_PROGRAMS) == 8 and set(build.author.ROLE_PROGRAMS.values()) == {'worker_request', 'agent_schema', 'agent_response_schema'} and (set(schema.SCHEMAS) == {'agent_schema', 'agent_response_schema'}), 'fixed request role and schema inventory differs')
    require(build.capture_controls() == controls and extensions() == frozen and (current.load_manifest()[1] == manifest_raw) and (current.capture_core(ROOT, baseline) == before), 'request import source changed')
    loaded_after = schema.current_imports(baseline, frozen)
    require(loaded_after == loaded_before, 'request import closure changed during recheck')
    require(not native_directory.exists() and (not native_directory.is_symlink()), 'source imports changed the native compilation directory')
    return {'schema': SCHEMA, 'passed': True, 'core': current.CORE, 'catalog': current.CATALOG, 'request': admission.pin(canonical(value)), 'complete_core_source_files': len(before), 'entry_modules': list(ENTRY_MODULES), 'loaded_repository_sources': loaded_after, 'source_import_directory': str(preflight_directory), 'native_build_directory_unchanged': True, 'historical_controls': value['historical_controls'], 'role_programs': build.author.ROLE_PROGRAMS, 'native_target_entries': 0, 'source_after': True, **{key: False for key in current.FALSE_BOUNDARIES}}

def run_preflight(baseline, controls, output):
    output = Path(output)
    captured = request(baseline, controls, output)
    raw = canonical(captured)
    with (output / 'source-import-preflight.request').open('xb') as stream:
        stream.write(raw)
    argv = _package_context.current().forward_python([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--child'])
    receipt = {'schema': 'hepta.hia.current-request-import-process.v1', 'request': admission.pin(raw), 'argv': argv, 'timeout_seconds': 30, 'completed': False, 'timed_out': False, 'returncode': None}
    stdout, stderr, primary = (b'', b'', None)
    try:
        result = subprocess.run(argv, input=raw, capture_output=True, cwd=ROOT, env={'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1'}, timeout=30, check=False)
        stdout, stderr = (result.stdout, result.stderr)
        receipt.update(completed=True, returncode=result.returncode)
    except BaseException as exc:
        primary = exc
        receipt.update(error=repr(exc), timed_out=isinstance(exc, subprocess.TimeoutExpired))
        if isinstance(exc, subprocess.TimeoutExpired):
            stdout, stderr = (exc.stdout or b'', exc.stderr or b'')
        raise
    finally:
        failures = []
        for name, data in (('stdout', stdout), ('stderr', stderr), ('process.json', canonical(receipt))):
            try:
                require(type(data) is bytes, 'original import preflight stream is not bytes')
                with (output / ('source-import-preflight.' + name)).open('xb') as stream:
                    stream.write(data)
            except BaseException as exc:
                failures.append((name, exc))
        if failures:
            detail = '; '.join((name + ': ' + repr(exc) for name, exc in failures))
            if primary is not None:
                primary.add_note('Import preflight evidence failures: ' + detail)
            else:
                raise admission.SourceRefused(detail) from failures[0][1]
    require(result.returncode == 0 and result.stderr == b'', 'request source import preflight failed')
    report = json.loads(result.stdout, object_pairs_hook=admission.unique_object)
    require(canonical(report) == result.stdout and report.get('schema') == SCHEMA and (report.get('passed') is True) and (report.get('source_after') is True) and (report.get('core') == current.CORE) and (report.get('catalog') == current.CATALOG) and (report.get('request') == admission.pin(raw)) and (report.get('entry_modules') == list(ENTRY_MODULES)) and (report.get('source_import_directory') == str(output / 'source-import-module-workspace')) and (report.get('native_build_directory_unchanged') is True) and (report.get('historical_controls') == captured['historical_controls']) and (type(report.get('native_target_entries')) is int) and (report['native_target_entries'] == 0) and all((report.get(key) is False for key in current.FALSE_BOUNDARIES)), 'request import preflight receipt differs')
    require(extensions() == captured['extensions'], 'request import driver changed')
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--child', action='store_true', required=True)
    parser.parse_args()
    raw = sys.stdin.buffer.read(65537)
    require(len(raw) <= 65536, 'import preflight request exceeds bound')
    value = json.loads(raw, object_pairs_hook=admission.unique_object)
    require(canonical(value) == raw, 'noncanonical import preflight request')
    sys.stdout.buffer.write(canonical(check(value)))
if __name__ == '__main__':
    main()
