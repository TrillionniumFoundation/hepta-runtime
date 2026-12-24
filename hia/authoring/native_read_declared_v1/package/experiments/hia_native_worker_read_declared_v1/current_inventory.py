"""Capture actual current read component outputs into a physical inventory.

This bounded staging author preserves each original producer and BUILD. It is
not an installation, cold or Worker receipt. Launcher/capsule inputs are separate.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import json
import os
from pathlib import Path
import stat
import sys
import traceback
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
from hia_native_worker_read_declared_v1 import current_profile as current
ROOT = _package_context.current().core_root
HERE = Path(__file__).resolve().parent
PROFILE = 'declared-native-read-component-inventory-development-v1'
MANIFEST_PIN = _package_context.current().bound_value('current_inventory.py', 'MANIFEST_PIN')
COMPONENTS = ('request', 'business', 'store', 'artifact', 'carrier')
MAX_FILE = 8 << 20
FALSE_BOUNDARIES = current.FALSE_BOUNDARIES
DRIVERS = ('__init__.py', 'current_inventory.py', 'CURRENT_INVENTORY_INPUTS.json', 'current_profile.py', 'CURRENT_CORE_PINS.json', 'schema_modules.py', 'schema_contract.py', 'GENERATED_PROGRAMS.json')
EXTENSIONS = tuple(('experiments/hia_native_worker_read_declared_v1/' + n for n in DRIVERS)) + ('experiments/hia_native_worker_release_recovery_v1/__init__.py', 'experiments/hia_native_worker_release_recovery_v1/source_admission.py')
require, canonical = (current.require, current.canonical)

def load_inputs():
    raw = admission.read_regular(_package_context.package_input(HERE, 'CURRENT_INVENTORY_INPUTS.json'))
    require(admission.pin(raw) == MANIFEST_PIN, 'physical inventory input manifest changed')
    value = json.loads(raw, object_pairs_hook=admission.unique_object)
    require(canonical(value) == raw and value.get('schema') == 'hepta.hia.current-native-read-component-inventory-inputs.v1' and (value.get('profile') == PROFILE) and (value.get('core') == current.CORE) and (value.get('catalog') == current.CATALOG) and (set(value.get('components', {})) == set(COMPONENTS)) and (len(value.get('physical_files', {})) == 26) and (len(value.get('role_names', [])) == len(set(value.get('role_names', []))) == 19) and (set(value['role_names']) < set(value['physical_files'])) and (value.get('historical_full_worker_authority_selected') is False) and (value.get('component_results_promoted') is False) and (value.get('launcher_included') is False) and (value.get('capsule_included') is False) and all((value.get(k) is False for k in FALSE_BOUNDARIES)), 'closed current component inventory differs')
    for name, row in value['physical_files'].items():
        require(len(admission.relative_parts(name)) == 1 and row['component'] in COMPONENTS and (row['kind'] in ('ELF', 'Store-module', 'Store-cost-ELF')) and (row['mode'] in ('0400', '0500')) and (type(row['bytes']) is int) and (0 < row['bytes'] <= MAX_FILE), 'invalid physical member')
        admission.relative_parts(row['relative_path'])
    return (value, raw)

def capture_file(root, name, pin, mode):
    """Preserve the exact single-mode capture API for installed and ordinary inputs."""
    require(type(mode) is int, 'invalid component file capture')
    raw, identity, _ = _capture_file(root, name, pin, (mode,))
    return (raw, identity)

def capture_cost_flat(root, name, pin):
    """Capture an uninstalled compile_stage output and retain its actual mode."""
    return _capture_file(root, name, pin, (0o600, 0o644))

def _capture_file(root, name, pin, modes):
    """Observe the original directory chain and regular file without following links."""
    root = Path(root)
    require(root.is_absolute() and type(modes) is tuple and len(modes) > 0 and all(type(mode) is int for mode in modes) and (type(pin) is dict) and (set(pin) == {'bytes', 'sha256'}) and (type(pin['bytes']) is int) and (0 <= pin['bytes'] <= MAX_FILE), 'invalid component file capture')
    parts = admission.relative_parts(name)
    descriptors, links = ([], [])
    primary = None
    try:
        root_before = root.lstat()
        require(stat.S_ISDIR(root_before.st_mode), 'component root must be a directory')
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        descriptors.append(directory)
        require(admission.identity(root_before) == admission.identity(os.fstat(directory)), 'component root changed before opening')
        for part in parts[:-1]:
            parent = directory
            before = os.stat(part, dir_fd=parent, follow_symlinks=False)
            require(stat.S_ISDIR(before.st_mode), 'component parent must be a directory')
            directory = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            descriptors.append(directory)
            require(admission.identity(before) == admission.identity(os.fstat(directory)), 'component parent changed before opening')
            links.append((parent, part, admission.identity(before)))
        before = os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and (stat.S_IMODE(before.st_mode) in modes) and (before.st_size == pin['bytes']), 'component file type/mode/links/extent differs')
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        descriptors.append(fd)
        require(admission.identity(before) == admission.identity(os.fstat(fd)), 'component file changed before opening')
        remaining = pin['bytes'] + 1
        chunks = []
        while remaining:
            block = os.read(fd, min(remaining, 1 << 20))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        raw = b''.join(chunks)
        require(admission.identity(before) == admission.identity(os.fstat(fd)) == admission.identity(os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)) and admission.pin(raw) == pin, 'component file changed or bytes differ')
        for parent, part, identity in links:
            require(admission.identity(os.stat(part, dir_fd=parent, follow_symlinks=False)) == identity, 'component parent path changed during capture')
        require(admission.identity(root.lstat()) == admission.identity(root_before), 'component root path changed during capture')
        return (raw, {'root': list(admission.identity(root_before)), 'parents': [{'name': part, 'identity': list(identity)} for _, part, identity in links], 'file': list(admission.identity(before))}, stat.S_IMODE(before.st_mode))
    except OSError as exc:
        primary = admission.SourceRefused('component capture failed: ' + str(exc))
        raise primary from exc
    except BaseException as exc:
        primary = exc
        raise
    finally:
        failures = []
        for fd in reversed(descriptors):
            try:
                os.close(fd)
            except BaseException as exc:
                failures.append(exc)
        if failures:
            detail = 'component descriptor cleanup: ' + repr(failures)
            if primary is not None:
                primary.add_note(detail)
            else:
                raise admission.SourceRefused(detail) from failures[0]

def validate_report(name, report, selection, manifest):
    require(name in COMPONENTS and type(report) is dict and (report.get('schema') == selection['schema']) and (report.get('profile') == selection['profile']) and (report.get('passed') is True) and (report.get('phase') == 'completed') and (report.get('core') == current.CORE) and (report.get('catalog') == current.CATALOG) and (report.get('source_after') is True) and (report.get('mappings_closed') is True) and (report.get('cleanup_errors') == []) and (type(report.get('complete_core_source_files')) is int) and (report['complete_core_source_files'] == current.FILES) and (report.get('complete_core_snapshot') == manifest['core_snapshot']) and (report.get('retained_B3') == manifest['retained_B3']) and (report.get('fresh_cold_campaign') is None) and (type(report.get('native_compile_or_pack_calls')) is int) and (report['native_compile_or_pack_calls'] == selection['native_compile_or_pack_calls']) and (len(report.get('native_calls', [])) == selection['native_compile_or_pack_calls']) and all((report.get(k) is False for k in FALSE_BOUNDARIES)), 'component report scope/source/completion differs: ' + name)
    if name == 'request':
        require(type(report.get('native_module_owner_calls')) is int and report['native_module_owner_calls'] == 20, 'current schema owner calls missing')

def selector(report, path):
    value = report
    for part in path:
        require(type(value) is dict and part in value, 'missing component result selector')
        value = value[part]
    return value

def validate_members(reports, manifest):
    expected = manifest['physical_files']
    for family in ('request', 'business'):
        names = {n for n, row in expected.items() if row['component'] == family}
        require(set(reports[family].get('native_executables', {})) == names, 'component executable role inventory differs: ' + family)
    require(set(reports['store'].get('engine', {}).get('modules', {})) == {'0', '1', '2', '3'}, 'complete Store module inventory differs')
    for name, row in expected.items():
        value = selector(reports[row['component']], row['report_selector'])
        pin = {k: row[k] for k in ('bytes', 'sha256')}
        if type(value) is str:
            require(value == row['sha256'], 'Store companion result changed')
        else:
            require(type(value) is dict and {k: value.get(k) for k in pin} == pin, 'component member output identity differs: ' + name)
    flat = manifest['cost_flat']
    calls = [r for r in reports['store']['native_calls'] if r.get('case') == flat['report_case']]
    require(len(calls) == 1 and calls[0].get('image') == flat['image'], 'Store cost embedded image differs')

def entry_modules():
    from tools import qualify_hia_selfhost_cli, hia_native_store_build_support
    for module in (qualify_hia_selfhost_cli, hia_native_store_build_support):
        require(Path(module.__file__) == _package_context.mapped_input(ROOT, module.__name__.replace('.', '/') + '.py'), 'physical inventory helper came from a foreign source')
    return (qualify_hia_selfhost_cli.inspect_executable, hia_native_store_build_support.verify_executable)

def imported_sources(baseline, frozen):
    from hia_native_worker_read_declared_v1.schema_modules import current_imports
    return current_imports(baseline, frozen)

def preflight():
    baseline, baseline_raw = current.load_manifest()
    before = current.capture_core(ROOT, baseline)
    manifest, raw = load_inputs()
    frozen = {n: admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, n))) for n in EXTENSIONS}
    entry_modules()
    loaded = imported_sources(baseline, frozen)
    require(admission.pin(canonical(before)) == manifest['core_snapshot'] and current.capture_core(ROOT, baseline) == before and (current.load_manifest()[1] == baseline_raw) and (load_inputs() == (manifest, raw)), 'complete current inventory source changed')
    for name, pin in frozen.items():
        require(admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) == pin, 'inventory author changed')
    return {'schema': 'hepta.hia.current-native-read-inventory-source-preflight.v1', 'core': current.CORE, 'catalog': current.CATALOG, 'profile': PROFILE, 'passed': True, 'source_after': True, 'complete_core_source_files': len(before), 'role_names': manifest['role_names'], 'physical_files': len(manifest['physical_files']), 'components': manifest['components'], 'loaded_repository_sources': loaded, 'native_target_entries': 0, 'launcher_included': False, 'capsule_included': False, **{k: False for k in FALSE_BOUNDARIES}}

def save(path, raw, mode):
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(mode)

def capture_components(roots, manifest, retained=None):
    require(type(roots) is dict and set(roots) == set(COMPONENTS), 'all five original component build directories required')
    reports = {}
    if retained is None:
        retained = {}
    for name in COMPONENTS:
        root = Path(roots[name])
        pin = manifest['components'][name]['report']
        raw, identity = capture_file(root, 'BUILD.json', pin, 384)
        report = json.loads(raw, object_pairs_hook=admission.unique_object)
        require(canonical(report) == raw, 'component BUILD encoding differs')
        validate_report(name, report, manifest['components'][name], manifest)
        reports[name] = report
        retained[name, 'BUILD.json'] = (raw, identity, pin, 384)
    validate_members(reports, manifest)
    flat = manifest['cost_flat']
    raw, identity, cost_mode = capture_cost_flat(roots['store'], flat['relative_path'], flat['image'])
    retained['store', flat['relative_path']] = (raw, identity, flat['image'], cost_mode)
    cost_flat = raw
    inspect, verify_cost = entry_modules()
    products = {}
    for name, row in manifest['physical_files'].items():
        pin = {k: row[k] for k in ('bytes', 'sha256')}
        mode = int(row['mode'], 8)
        raw, identity = capture_file(roots[row['component']], row['relative_path'], pin, mode)
        if row['kind'] == 'ELF':
            inspect(raw)
        elif row['kind'] == 'Store-cost-ELF':
            verify_cost(raw, cost_flat)
        retained[row['component'], row['relative_path']] = (raw, identity, pin, mode)
        products[name] = raw
    require(len(products) == 26, 'physical inventory incomplete')
    return (reports, products, retained)

def recheck_components(roots, retained):
    for (component, name), (raw, identity, pin, mode) in retained.items():
        require(capture_file(roots[component], name, pin, mode) == (raw, identity), 'original component input changed before inventory publication')

def source_snapshot():
    baseline, baseline_raw = current.load_manifest()
    before = current.capture_core(ROOT, baseline)
    manifest, raw = load_inputs()
    frozen = {n: admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, n))) for n in EXTENSIONS}
    require(admission.pin(canonical(before)) == manifest['core_snapshot'], 'complete current source snapshot differs')
    entry_modules()
    loaded = imported_sources(baseline, frozen)
    return (baseline, baseline_raw, before, manifest, raw, frozen, loaded)

def recheck_sources(snapshot):
    baseline, baseline_raw, before, manifest, raw, frozen, loaded = snapshot
    require(current.capture_core(ROOT, baseline) == before and current.load_manifest()[1] == baseline_raw and (load_inputs() == (manifest, raw)), 'inventory source domain changed')
    for name, pin in frozen.items():
        require(admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) == pin, 'inventory author changed')
    require(imported_sources(baseline, frozen) == loaded, 'inventory import domain changed')

def inventory_record(manifest):
    return {'schema': 'hepta.hia.current-native-read-physical-inventory.v1', 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'source_manifest': MANIFEST_PIN, 'core_snapshot': manifest['core_snapshot'], 'retained_B3': manifest['retained_B3'], 'components': manifest['components'], 'role_names': manifest['role_names'], 'files': {name: {k: row[k] for k in ('bytes', 'sha256', 'mode', 'kind', 'component')} for name, row in manifest['physical_files'].items()}, 'physical_files': 26, 'native_target_entries': 0, 'launcher_included': False, 'capsule_included': False, 'historical_full_worker_authority_selected': False, 'component_results_promoted': False, **{key: False for key in FALSE_BOUNDARIES}}

def build(roots, output):
    require(type(roots) is dict and set(roots) == set(COMPONENTS), 'all five component roots required')
    roots = {name: Path(path) for name, path in roots.items()}
    output = Path(output)
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent and (not output.exists()) and (not _package_context.overlaps_sources(output, ROOT)) and (len(set(roots.values())) == len(COMPONENTS)) and all((root.is_absolute() and root.resolve(strict=True) == root and (not output.is_relative_to(root)) and (not root.is_relative_to(output)) for root in roots.values())), 'distinct immutable inputs and fresh output required')
    snapshot = source_snapshot()
    manifest = snapshot[3]
    output.mkdir(mode=448)
    members = output / 'members'
    report = {'schema': 'hepta.hia.current-native-read-inventory-staging.v1', 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'complete_core_source_files': len(snapshot[2]), 'complete_core_snapshot': manifest['core_snapshot'], 'author_sources': snapshot[5], 'loaded_repository_sources': snapshot[6], 'source_manifest': MANIFEST_PIN, 'components': manifest['components'], 'native_target_entries': 0, 'phase': 'capturing', 'passed': False, 'source_after': False, 'component_inputs_after': False, 'copied_outputs_after': False, 'cleanup_errors': [], 'launcher_included': False, 'capsule_included': False, 'component_results_promoted': False, **{key: False for key in FALSE_BOUNDARIES}}
    retained = {}
    products = {}
    written = {}
    primary = None
    try:
        reports, products, retained = capture_components(roots, manifest, retained)
        report['component_input_observations'] = [{'component': component, 'relative_path': name, 'pin': pin, 'mode': format(mode, '04o'), 'identity': identity} for (component, name), (_, identity, pin, mode) in sorted(retained.items())]
        members.mkdir(mode=448)
        for name, raw in products.items():
            row = manifest['physical_files'][name]
            mode = int(row['mode'], 8)
            save(members / name, raw, mode)
            written[name] = (raw, {k: row[k] for k in ('bytes', 'sha256')}, mode)
        raw_inventory = canonical(inventory_record(manifest))
        save(output / 'INVENTORY.json', raw_inventory, 256)
        report['inventory'] = admission.pin(raw_inventory)
        report['role_names'] = manifest['role_names']
        report['physical_files'] = len(written)
        report['payload_bytes'] = sum((len(raw) for raw, _, _ in written.values()))
        report['phase'] = 'captured'
    except BaseException as exc:
        primary = exc
        report['error'] = {'type': type(exc).__name__, 'message': str(exc)}
        report['phase'] = 'failed'
        raise
    finally:
        failures = []
        try:
            recheck_components(roots, retained)
            report['component_inputs_after'] = bool(retained)
        except BaseException as exc:
            failures.append(exc)
        try:
            for name, (raw, pin, mode) in written.items():
                require(capture_file(members, name, pin, mode)[0] == raw, 'copied physical member changed')
            if len(written) == 26:
                require(admission.read_regular(output / 'INVENTORY.json') == canonical(inventory_record(manifest)), 'physical inventory record changed')
                members.chmod(320)
                report['copied_outputs_after'] = True
        except BaseException as exc:
            failures.append(exc)
        try:
            recheck_sources(snapshot)
            report['source_after'] = True
        except BaseException as exc:
            failures.append(exc)
        report['cleanup_errors'] = [repr(exc) for exc in failures]
        if primary is None and (not failures):
            report['phase'] = 'completed'
            report['passed'] = True
        else:
            report['phase'] = 'failed'
        try:
            save(output / 'BUILD.json', canonical(report), 384)
        except BaseException as exc:
            failures.append(exc)
        if failures:
            detail = 'inventory finalization: ' + repr(failures)
            if primary is not None:
                primary.add_note(detail)
            else:
                raise admission.SourceRefused(detail) from failures[0]
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-import-preflight', action='store_true')
    for name in COMPONENTS:
        parser.add_argument('--' + name + '-build', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.source_import_preflight:
        require(args.output is None and all((getattr(args, name + '_build') is None for name in COMPONENTS)), 'preflight does not stage inputs')
        result = preflight()
    else:
        require(args.output is not None and all((getattr(args, name + '_build') is not None for name in COMPONENTS)), 'all original build roots and output required')
        result = build({name: getattr(args, name + '_build') for name in COMPONENTS}, args.output)
    print(canonical(result).decode(), end='')
    return 0
if __name__ == '__main__':
    raise SystemExit(main())
