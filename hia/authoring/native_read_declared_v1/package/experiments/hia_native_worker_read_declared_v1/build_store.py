"""Rebuild the complete retained Store component in the exact fixed declared Core domain.

The 69 original inputs are independently matched to the complete current Git
inventory. Original v95 lineage, 49 bounded stages and all three direct tests
are executed again. No historical qualification or cold claim is transferred.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import ast
import importlib
import json
from pathlib import Path
import sys
import time
import traceback
import unittest
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
from hia_native_worker_read_declared_v1 import current_profile as current
from experiments.hia_native_worker_read_recovery_v1 import build_store as original
from experiments.hia_native_worker_read_recovery_v1.compile_programs import B3_BYTES, B3_SHA256, B3_SOURCE, B3_SOURCE_PIN
ROOT, HERE = (_package_context.current().core_root, Path(__file__).resolve().parent)
RETAINED = _package_context.current().core_root / 'experiments' / 'hia_native_worker_read_recovery_v1'
PROFILE = 'declared-native-read-store-development-v1'
FALSE_BOUNDARIES = tuple(dict.fromkeys((*current.FALSE_BOUNDARIES, 'native_store_engine_qualified')))
DRIVERS = (*('experiments/hia_native_worker_read_declared_v1/' + name for name in ('__init__.py', 'build_store.py', 'current_profile.py', 'CURRENT_CORE_PINS.json', 'schema_modules.py', 'schema_contract.py', 'GENERATED_PROGRAMS.json')), *('experiments/hia_native_worker_read_recovery_v1/' + name for name in ('__init__.py', 'build_store.py', 'compile_programs.py', 'current_author.py', 'STORE_SOURCE_PINS.json')), 'experiments/hia_native_worker_release_recovery_v1/__init__.py', 'experiments/hia_native_worker_release_recovery_v1/source_admission.py')
EXTENSIONS = DRIVERS
ORIGINAL_FUNCTIONS = ('compatibility', 'engine', 'companion', 'cost_sequence', 'run_direct_tests')
ENTRY_MODULES = ('hia_native_worker_read_declared_v1.build_store', 'hia_native_worker_read_declared_v1.schema_modules', 'experiments.hia_compiler_modules_v5_workspace.owner_selection', 'tools.hia_store_v95_compiler', 'tools.hia_native_store_contract', 'tools.build_hia_agent_store', 'tools.build_hia_agent_batch_commit', 'tools.build_hia_agent_store_cost_sequence', 'tools.hia_native_store_build_support', 'tools.qualify_hia_native_store', 'tools.qualify_hia_selfhost', 'tools.qualify_hia_selfhost_cli', 'tools.run_hia_unittest_gate', 'tests.test_hia_agent_store_runtime', 'hepta.hia_agent_assembly', 'hepta.hia_json_preflight_native')
require, canonical = (current.require, current.canonical)
save = original.save

def capture_inputs(baseline):
    current.admit_manifest(baseline)
    prior, prior_raw = admission.load_manifest()
    stored_raw = admission.read_regular(RETAINED / 'STORE_SOURCE_PINS.json')
    stored = json.loads(stored_raw, object_pairs_hook=admission.unique_object)
    original.admit_inputs(stored, prior)
    require(len(stored['current_files']) == 69 and all((baseline['core_files'].get(name) == pin for name, pin in stored['current_files'].items())), 'original Store source is not an exact member of current Core')
    sources = {name: admission.capture(ROOT, name, baseline['core_files'][name]) for name in original.EXPECTED_INPUTS}
    manifest = {'schema': 'hepta.hia.declared-store-source-relation.v1', 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'current_files': {name: baseline['core_files'][name] for name in original.EXPECTED_INPUTS}, 'original_plan': {'path': original.PLAN, **original.PLAN_PIN}, 'original_units': 26, 'original_modules': 4, 'original_direct_tests': list(original.DIRECT_TESTS), 'required_companions': list(original.COMPANIONS), 'retained_comparison': {'core': stored['core'], 'store_manifest': admission.pin(stored_raw), 'core_manifest': admission.pin(prior_raw), 'exact_current_members': 69, 'historical_receipts_consumed': False, 'qualification_transferred': False}, **{key: False for key in FALSE_BOUNDARIES}}
    return (manifest, sources, stored_raw, prior_raw)

def imported_sources(baseline, frozen):
    from hia_native_worker_read_declared_v1.schema_modules import current_imports
    return current_imports(baseline, frozen)

def entry_modules():
    modules = {name: importlib.import_module(name) for name in ENTRY_MODULES}
    for name, module in modules.items():
        expected = _package_context.mapped_input(ROOT, (_package_context.current().module_source(name) if name == _package_context.current().module_prefix or name.startswith(_package_context.current().module_prefix + '.') else name.replace('.', '/') + '.py'))
        require(getattr(module, '__file__', None) == str(expected), 'current Store public entry came from a different source: ' + name)
    return modules

def preflight():
    baseline, baseline_raw = current.load_manifest()
    before = current.capture_core(ROOT, baseline)
    manifest, sources, stored_raw, prior_raw = capture_inputs(baseline)
    frozen = {name: admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}
    modules = entry_modules()
    contract = modules['tools.hia_native_store_contract']
    require(contract.ROOT == ROOT and modules['tools.build_hia_agent_store'].ROOT == ROOT, 'Store helper source root differs')
    contract.validate_original_sources(ROOT)
    original.admit_plan(sources[original.PLAN])
    modules['tools.hia_store_v95_compiler'].source_identity(sources['examples/hia_bootstrap/agent_store_compiler_v95.hepta'])
    names = unittest.defaultTestLoader.getTestCaseNames(modules['tests.test_hia_agent_store_runtime'].NativeStoreArgv)
    require(len(names) == 3 and set(names) == set(original.DIRECT_TESTS), 'original direct Store test inventory differs')
    driver_raw = admission.read_regular(RETAINED / 'build_store.py')
    tree = ast.parse(driver_raw)
    nodes = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in ORIGINAL_FUNCTIONS}
    require(set(nodes) == set(ORIGINAL_FUNCTIONS), 'complete original Store helper inventory differs')
    loaded = imported_sources(baseline, frozen)
    require(current.capture_core(ROOT, baseline) == before and current.load_manifest()[1] == baseline_raw and (capture_inputs(baseline) == (manifest, sources, stored_raw, prior_raw)), 'current Store source changed during import preflight')
    for name, pin in frozen.items():
        require(admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) == pin, 'Store extension changed')
    return {'schema': 'hepta.hia.declared-store-import-preflight.v1', 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'current_input_relation': manifest, 'entry_modules': list(ENTRY_MODULES), 'loaded_repository_sources': loaded, 'complete_core_source_files': len(before), 'original_function_asts': {name: admission.pin(ast.dump(node, include_attributes=False).encode()) for name, node in nodes.items()}, 'original_direct_tests': list(original.DIRECT_TESTS), 'native_target_entries': 0, 'passed': True, 'source_after': True, **{key: False for key in FALSE_BOUNDARIES}}

def build(core_root, compiler, output):
    core_root, compiler, output = (Path(p).absolute() for p in (core_root, compiler, output))
    require(core_root == ROOT, 'current Store builder requires its own source root')
    baseline, baseline_raw = current.load_manifest()
    before = current.capture_core(ROOT, baseline)
    manifest, sources, stored_raw, prior_raw = capture_inputs(baseline)
    plan = original.admit_plan(sources[original.PLAN])
    compiler_raw = admission.read_regular(compiler, max_bytes=B3_BYTES)
    require(admission.pin(compiler_raw) == {'bytes': B3_BYTES, 'sha256': B3_SHA256} and before[B3_SOURCE] == B3_SOURCE_PIN, 'retained B3 or current source differs')
    drivers = {name: admission.read_regular(_package_context.mapped_input(ROOT, name)) for name in DRIVERS}
    frozen = {name: admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}
    reader = admission.read_regular(Path(admission.__file__))
    output.mkdir(mode=448)
    save(output / 'INPUTS.json', canonical(manifest))
    stages = original.NativeStages(compiler, compiler_raw, before['tools/hia_selfhost_child.py']['sha256'])
    report = {'schema': 'hepta.hia.declared-native-store-development-build.v1', 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'retained_B3': admission.pin(compiler_raw), 'fresh_cold_campaign': None, 'source_relation': manifest, 'driver_sources': {n: admission.pin(b) for n, b in drivers.items()}, 'source_reader': admission.pin(reader), 'original_cold_builder_called': False, 'phase': 'source-import-preflight', 'passed': False, **{key: False for key in FALSE_BOUNDARIES}}
    started, primary = (time.monotonic(), None)
    try:
        report['source_import_preflight'] = preflight()
        from tools.hia_native_store_contract import validate_original_sources
        from tools.qualify_hia_native_store import artifacts
        report['phase'] = 'original-v95-lineage'
        v95, lineage = original.compatibility(output / 'v95-source', compiler, sources['examples/hia_bootstrap/agent_store_compiler_v95.hepta'], stages)
        report['compatibility_lineage'] = lineage
        report['phase'] = 'native-store'
        executable, engine = original.engine(output / 'engine', v95, sources, plan, stages)
        report['engine'] = engine
        report['phase'] = 'native-companions'
        initializer = original.companion(output / 'initialize', compiler, sources, stages, 'initialize')
        batch = original.companion(output / 'batch', compiler, sources, stages, 'batch')
        cost, link = original.cost_sequence(output / 'cost-sequence', compiler, sources, stages)
        report['cost_link'] = link
        selected = (executable, output / 'engine/module-root', initializer, batch, cost)
        before_artifacts = artifacts(*selected)
        report['artifacts'] = before_artifacts
        report['phase'] = 'original-direct-runtime'
        direct = original.run_direct_tests(selected, output / 'controls')
        require(artifacts(*selected) == before_artifacts and len(stages.calls) == 49, 'current Store artifacts or original stage inventory changed')
        validate_original_sources(ROOT)
        report.update(passed=True, phase='completed', original_direct_controls=direct, development_original_direct_controls_passed=True)
    except BaseException as exc:
        primary = exc
        report.update(passed=False, error=traceback.format_exc())
        raise
    finally:
        failures = []
        try:
            stages.recheck()
            require(current.capture_core(ROOT, baseline) == before and current.load_manifest()[1] == baseline_raw and (capture_inputs(baseline) == (manifest, sources, stored_raw, prior_raw)), 'current Store source relation changed')
            for name, raw in drivers.items():
                require(admission.read_regular(_package_context.mapped_input(ROOT, name)) == raw, 'current Store driver changed')
            require(admission.read_regular(Path(admission.__file__)) == reader, 'bounded source reader changed')
            entry_modules()
            report['loaded_repository_sources'] = imported_sources(baseline, frozen)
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
                primary.add_note('Current Store cleanup/source observations: ' + detail)
            else:
                raise admission.SourceRefused(detail) from failures[0][1]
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
    require(args.core_source_root is not None and args.compiler is not None and (args.output is not None), 'complete current Store inputs required')
    report = build(args.core_source_root, args.compiler, args.output)
    print(json.dumps({key: report[key] for key in ('passed', 'phase', 'native_compile_or_pack_calls', 'source_after', 'mappings_closed')}, sort_keys=True))
if __name__ == '__main__':
    main()
