"""Explicit bounded compilation of the complete current request schemas.

The original SCC partition retains every function body. Four existing HIA
owners retain their allocations and wall20/CPU10/cleanup3 process bounds.
The existing HIA 99-byte bridge adapts their slot entry to the classic ABI.
This development component grants no cold or whole Worker authority.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import ctypes
import json
import os
from pathlib import Path
import resource
import struct
import sys
import time
import traceback
ROOT = _package_context.current().core_root
if __package__ in (None, ''):
    sys.path.insert(0, str(ROOT))
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
from experiments.hia_native_worker_read_declared_v1 import current_profile as current
from experiments.hia_native_worker_read_declared_v1 import schema_contract
PROFILE = 'current-declared-retained-read-schema-modules-development-v1'
REQUEST = 'hepta.hia.current-read-schema-module-request.v1'
NATIVE = 'hepta.hia.current-read-schema-module-native.v1'
PARTS, LIMIT = (4, 1 << 20)
BRIDGE_SOURCE = 'experiments/hia_compiler_modules_v5_install/bridge_packer.hepta'
EXTENSIONS = ('experiments/hia_native_worker_read_declared_v1/__init__.py', 'experiments/hia_native_worker_read_declared_v1/schema_modules.py', 'experiments/hia_native_worker_read_declared_v1/current_profile.py', 'experiments/hia_native_worker_read_declared_v1/CURRENT_CORE_PINS.json', 'experiments/hia_native_worker_read_declared_v1/schema_contract.py', 'experiments/hia_native_worker_read_declared_v1/GENERATED_PROGRAMS.json', 'experiments/hia_native_worker_release_recovery_v1/__init__.py', 'experiments/hia_native_worker_release_recovery_v1/source_admission.py')
SCHEMAS = schema_contract.schemas()
require, canonical = (current.require, current.canonical)

def digest(raw):
    return admission.pin(raw)['sha256']

def save(path, raw, mode=384):
    with Path(path).open('xb') as stream:
        stream.write(raw)
    Path(path).chmod(mode)

def read(path, limit=LIMIT):
    return admission.read_regular(Path(path), max_bytes=limit)

def extensions():
    return {name: admission.pin(read(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}

def bind_bodies(document, workspace_raw, facts_raw, namespace):
    """Independently bind every original function to one unchanged module body."""
    from experiments.hia_word64_consumers.word64_partition_binding import bind_partition
    from experiments.hia_word64_consumers.word64_workspace_protocol import capture_workspace, wire
    facts = bind_partition(workspace_raw, facts_raw, namespace, PARTS)
    captured = capture_workspace(workspace_raw, entry='f0')
    workspace = json.loads(workspace_raw, object_pairs_hook=admission.unique_object)
    require(workspace_raw == wire(workspace) and facts_raw == wire(facts), 'partition encoding differs')
    original = document['functions']
    merged = [f for module in workspace['modules'] for f in module['core']['functions']]
    before = {f['name']: wire(f) for f in original}
    after = {f['name']: wire(f) for f in merged}
    require(len(before) == len(original) == len(merged) == len(after) and before == after and (facts['complete_core_sha256'] == digest(wire(document))) and (facts['budgets'] == json.loads(captured.budgets_json)), 'schema module omitted, duplicated or changed an original body')
    rank = {f['name']: index for index, f in enumerate(original)}
    locations = {f['name']: index for index, module in enumerate(workspace['modules']) for f in module['core']['functions']}
    calls = {f['name']: {op['attrs']['function'] for block in f['blocks'] for op in block['ops'] if op['op'] == 'call'} for f in original}
    external = [{target for f in module['core']['functions'] for target in calls[f['name']] if locations[target] != index} for index, module in enumerate(workspace['modules'])]
    for index, module in enumerate(workspace['modules']):
        imported = [{'alias': name, 'module': workspace['modules'][locations[name]]['core']['module'], 'symbol': name} for name in sorted(external[index], key=rank.__getitem__)]
        visible = {name for members in external for name in members if locations[name] == index}
        if locations['f0'] == index:
            visible.add('f0')
        require(module['imports'] == imported and module['exports'] == sorted(visible, key=rank.__getitem__), 'schema module import/export changed an original call relationship')
    require(facts['original_function_bodies_changed'] is False and facts['unreachable_functions_removed'] is False and (facts['native_graph_executed'] is False) and (facts['automatic_default_partitioning_added'] is False), 'schema partition claimed an unobserved qualification')
    return facts

def partition(name, source):
    from hepta.hia_agent_assembly import assemble_program
    from experiments.hia_word64_consumers.word64_partition_binding import partition as original
    require(type(name) is str and name in SCHEMAS and (admission.pin(source) == {k: SCHEMAS[name][k] for k in ('bytes', 'sha256')}), 'complete current schema source differs')
    workspace, facts = original(source, name, PARTS)
    value = bind_bodies(assemble_program(source).as_dict(), workspace, facts, name)
    require(value['counts'] == SCHEMAS[name]['counts'] and admission.pin(workspace) == SCHEMAS[name]['workspace'] and (admission.pin(facts) == SCHEMAS[name]['partition']), 'current schema module inventory differs')
    return (workspace, facts, value)

def dependencies(folder):
    require(not any((k.startswith('HEPTA_HIA_') for k in os.environ)), 'ambient native selector')
    for key in ('HIA_COMPILER_MODULE_V4_OUTPUT', 'HIA_COMPILER_MODULE_V5_OUTPUT'):
        value = os.environ.get(key)
        require(value is None or value == str(folder), 'foreign module output selection')
        os.environ[key] = str(folder)
    path = str(_package_context.mapped_input(ROOT, 'experiments/hia_compiler_modules_v5'))
    if path not in sys.path:
        sys.path.insert(0, path)
    from hepta import hia_module_compiler_v9_producer as policy
    from experiments.hia_compiler_modules_v5_workspace import owner_selection, compile_workspace
    from experiments.hia_word64_consumers import word64_pipeline, word64_products
    import native_transport_v5
    return (policy, owner_selection, compile_workspace, word64_pipeline, word64_products, native_transport_v5)

def current_imports(baseline, frozen_extensions):
    result = {}
    for name, module in tuple(sys.modules.items()):
        filename = getattr(module, '__file__', None)
        if not filename:
            continue
        path = Path(filename)
        relevant = name == 'hepta' or name.startswith(('hepta.', 'tools.', 'experiments.'))
        if path.is_absolute() and _package_context.contains_mapped_source(path, ROOT):
            relative = _package_context.mapped_name(path, ROOT)
            if relative in baseline['core_files']:
                raw = admission.capture(ROOT, relative, baseline['core_files'][relative])
            else:
                require(relative in frozen_extensions, 'import outside exact schema source domain: ' + relative)
                raw = read(path)
                require(admission.pin(raw) == frozen_extensions[relative], 'schema extension changed')
            result[relative] = admission.pin(raw)
        else:
            require(not relevant, 'repository import from a different root')
    return result

def owner_rows(policy):
    return {role: {'file': 'module-owner-' + role + '.image.bin', 'source': row[0], 'source_sha256': row[1], 'bytes': row[3], 'sha256': row[2]} for role, row in policy.OWNER_ROLES.items()}

def admit_request(value, policy, manifest_raw, frozen_extensions):
    keys = {'schema', 'profile', 'core', 'catalog', 'root', 'name', 'parts', 'source', 'workspace', 'partition', 'current_manifest', 'extensions', 'owners', 'budgets', 'target_execution'}
    require(type(value) is dict and set(value) == keys, 'closed schema request fields required')
    for key, bound in (('workspace', 8 << 20), ('partition', 2 << 20)):
        pin = value[key]
        require(type(pin) is dict and set(pin) == {'bytes', 'sha256'} and (type(pin['bytes']) is int) and (0 < pin['bytes'] <= bound) and (type(pin['sha256']) is str) and (len(pin['sha256']) == 64) and all((c in '0123456789abcdef' for c in pin['sha256'])), 'schema input pin differs')
    require(value['schema'] == REQUEST and value['profile'] == PROFILE and (value['core'] == current.CORE) and (value['catalog'] == current.CATALOG) and (value['root'] == str(ROOT)) and (type(value['name']) is str) and (value['name'] in SCHEMAS) and (type(value['parts']) is int) and (value['parts'] == PARTS) and (value['source'] == {k: SCHEMAS[value['name']][k] for k in ('bytes', 'sha256')}) and (value['workspace'] == SCHEMAS[value['name']]['workspace']) and (value['partition'] == SCHEMAS[value['name']]['partition']) and (value['current_manifest'] == admission.pin(manifest_raw)) and (value['extensions'] == frozen_extensions) and (value['owners'] == owner_rows(policy)) and (canonical(value['budgets']) == canonical({'wall_seconds': 20, 'CPU_seconds': 10, 'cleanup_seconds': 3, 'address_bytes': 256 << 20, 'stack_bytes': 8 << 20})) and (value['target_execution'] is False), 'closed schema module request differs')

def child(folder, expected_request):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))
    require(folder.is_absolute() and folder == Path.cwd() and (folder.resolve(strict=True) == folder), 'fixed private schema stage directory required')
    request_raw = read(folder / 'request.json', 65536)
    require(digest(request_raw) == expected_request, 'schema module request bytes differ')
    request = json.loads(request_raw, object_pairs_hook=admission.unique_object)
    baseline, manifest_raw = current.load_manifest()
    before = current.capture_core(ROOT, baseline)
    frozen_extensions = extensions()
    policy, _selection, _observer, pipeline, _products, transport = dependencies(folder)
    admit_request(request, policy, manifest_raw, frozen_extensions)
    require(canonical(request) == request_raw, 'noncanonical schema module request')
    current_imports(baseline, frozen_extensions)
    source, workspace, facts = (read(folder / name, limit) for name, limit in (('source.hepta', LIMIT), ('workspace.json', 8 << 20), ('partition.json', 2 << 20)))
    for key, raw in (('source', source), ('workspace', workspace), ('partition', facts)):
        require(admission.pin(raw) == request[key], 'schema module captured input differs')
    from experiments.hia_word64_consumers.word64_partition_binding import bind_partition
    bound = bind_partition(workspace, facts, request['name'], PARTS)
    require(bound['counts'] == SCHEMAS[request['name']]['counts'], 'complete schema counts differ')
    images = {role: read(folder.parent / 'owners' / row['file']) for role, row in request['owners'].items()}
    for role, image in images.items():
        require(admission.pin(image) == {k: request['owners'][role][k] for k in ('bytes', 'sha256')}, 'current schema owner image differs')
    observations, events, created = ([], [], [])
    primary = None
    report = {'schema': NATIVE, 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'request_sha256': expected_request, 'passed': False, 'budgets': request['budgets'], 'source': request['source'], 'workspace': request['workspace'], 'partition': request['partition'], **{key: False for key in current.FALSE_BOUNDARIES}}
    from experiments.hia_compiler_modules_v5_workspace.owned_native import OwnedFlatCompiler
    from hepta.hia_json_preflight_native import NativeHiaJsonImage

    class SourceBuiltOwner(OwnedFlatCompiler):

        def __init__(self, role):
            require(role in policy.OWNER_ROLES, 'closed current owner role required')
            self.folder, self.role = (folder, role)
            self.image, self.observations = (images[role], observations)
            row = request['owners'][role]
            actual = admission.capture(ROOT, row['source'], baseline['core_files'][row['source']])
            require(digest(actual) == row['source_sha256'], 'current owner source differs')
            self.loaded = NativeHiaJsonImage(self.image, digest(self.image))
            created.append(self)
            self.address = ctypes.cast(self.loaded._entry, ctypes.c_void_p).value
            require(self.address and ctypes.string_at(self.address, len(self.image)) == self.image, 'current owner RX bytes differ')
    try:
        result = pipeline._compile_with_owner_factory(workspace, 'f0', folder, transport, observations, events, lambda: {role: SourceBuiltOwner(role) for role in policy.OWNER_ROLES})
        require(len(observations) == 2 * PARTS + 2, 'schema native call inventory differs')
        report.update(passed=True, result=result)
    except BaseException as exc:
        primary = exc
        report['error'] = traceback.format_exc()
        raise
    finally:
        failures = []
        for owner in created:
            try:
                require(owner.loaded._mapping[:] == owner.image, 'schema owner RX bytes changed')
            except BaseException as exc:
                failures.append(('owner-recheck', exc))
            try:
                owner.loaded._mapping.close()
            except BaseException as exc:
                failures.append(('owner-close', exc))
        try:
            require(current.capture_core(ROOT, baseline) == before and current.load_manifest()[1] == manifest_raw and (extensions() == frozen_extensions) and (read(folder / 'request.json', 65536) == request_raw), 'schema source or frozen request changed')
            for filename, raw, bound_bytes in (('source.hepta', source, LIMIT), ('workspace.json', workspace, 8 << 20), ('partition.json', facts, 2 << 20)):
                require(read(folder / filename, bound_bytes) == raw, 'schema input changed')
            for role, raw in images.items():
                require(read(folder.parent / 'owners' / request['owners'][role]['file']) == raw, 'schema owner predecessor changed')
            report['loaded_repository_sources'] = current_imports(baseline, frozen_extensions)
            report['source_after'] = True
        except BaseException as exc:
            failures.append(('source-recheck', exc))
            report['source_after'] = False
        report.update(observations=observations, completed_native_calls=len(observations), events=events, mappings_closed=not any((stage == 'owner-close' for stage, _ in failures)), cleanup_errors=[{'stage': stage, 'error': repr(exc)} for stage, exc in failures])
        if failures:
            report['passed'] = False
        try:
            save(folder / 'native-result.json', canonical(report))
        except BaseException as exc:
            failures.append(('native report retention', exc))
            report['passed'] = False
            report['cleanup_errors'] = [{'stage': stage, 'error': repr(error)} for stage, error in failures]
        if failures:
            detail = '; '.join((stage + ': ' + repr(exc) for stage, exc in failures))
            if primary is not None:
                primary.add_note(detail)
            else:
                raise admission.SourceRefused(detail) from failures[0][1]

def prepare_owners(output, compiler, stages, baseline):
    from hepta import hia_module_compiler_v9_producer as policy
    output.mkdir(mode=448)
    directory = output / 'owners'
    directory.mkdir(mode=448)
    records = {}
    for role, row in policy.OWNER_ROLES.items():
        source = admission.capture(ROOT, row[0], baseline['core_files'][row[0]])
        require(digest(source) == row[1], 'current module owner HIA source differs')
        image, receipt = stages.compile(directory, 'module-owner-' + role, compiler, source)
        require(admission.pin(stages.images[image]) == {'bytes': row[3], 'sha256': row[2]}, 'actual current source-built schema owner differs')
        records[role] = {'source': row[0], 'source_pin': admission.pin(source), 'image': admission.pin(stages.images[image]), 'call': receipt['case']}
    bridge_source = admission.capture(ROOT, BRIDGE_SOURCE, baseline['core_files'][BRIDGE_SOURCE])
    bridge, receipt = stages.compile(directory, 'schema-bridge-packer', compiler, bridge_source)
    return (bridge, {'owners': records, 'bridge_packer': {'source': BRIDGE_SOURCE, 'source_pin': admission.pin(bridge_source), 'image': admission.pin(stages.images[bridge]), 'call': receipt['case']}})

def bridge_relation(image, entry):
    from experiments.hia_compiler_modules_v5_install.generate_bridge import MAGIC, template
    require(type(image) is bytes and type(entry) is int and (256 <= entry <= len(image) - 13) and (269 <= len(image)) and (32 + len(image) <= LIMIT), 'schema linked image cannot use the original bridge frame')
    prefix, holes = template()
    expected = bytearray(prefix)
    struct.pack_into('<i', expected, holes['call_displacement'], len(prefix) + entry - holes['call_displacement'] - 4)
    require(len(prefix) == 99 and len(prefix) + len(image) <= LIMIT, 'original bridge capacity differs')
    return (struct.pack('<4Q', MAGIC, len(image), entry, 0) + image, bytes(expected) + image)

def evidence_snapshot(folder):
    members = sorted((path for path in folder.iterdir() if path.name != 'component-result.json'))
    require(0 < len(members) <= 128 and folder.resolve(strict=True) == folder, 'schema evidence domain differs')
    return {path.name: admission.pin(read(path, (64 << 20) + 96)) for path in members}

def recheck_components(output, records):
    for name, row in records.items():
        require(name in SCHEMAS, 'unknown schema evidence component')
        if row.get('passed') is True or 'evidence_members' in row:
            require(evidence_snapshot(output / name) == row.get('evidence_members'), 'original schema evidence changed after reconciliation')

def build_schema(output, name, source, bridge, stages, record):
    from tools.hia_selfhost_process_owner import run_owned
    workspace, facts_raw, facts = partition(name, source)
    folder = output / name
    folder.mkdir(mode=448)
    for filename, raw in (('source.hepta', source), ('workspace.json', workspace), ('partition.json', facts_raw)):
        save(folder / filename, raw)
    _baseline, manifest_raw = current.load_manifest()
    policy, selection, observer, _pipeline, products, transport = dependencies(output)
    frozen_extensions = extensions()
    request = {'schema': REQUEST, 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'root': str(ROOT), 'name': name, 'parts': PARTS, 'source': admission.pin(source), 'workspace': admission.pin(workspace), 'partition': admission.pin(facts_raw), 'current_manifest': admission.pin(manifest_raw), 'extensions': frozen_extensions, 'owners': owner_rows(policy), 'budgets': {'wall_seconds': 20, 'CPU_seconds': 10, 'cleanup_seconds': 3, 'address_bytes': 256 << 20, 'stack_bytes': 8 << 20}, 'target_execution': False}
    admit_request(request, policy, manifest_raw, frozen_extensions)
    request_raw = canonical(request)
    save(folder / 'request.json', request_raw)
    record.update(name=name, profile=PROFILE, source=admission.pin(source), partition=admission.pin(facts_raw), workspace=admission.pin(workspace), budgets=facts['budgets'], original_counts=facts['counts'], passed=False, original_function_bodies_changed=False, unreachable_functions_removed=False)
    started = time.monotonic()
    primary = None
    try:
        owner = run_owned(_package_context.current().forward_python([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--child', str(folder), '--request-sha256', digest(request_raw)]), cwd=folder, env={'PATH': '/usr/bin:/bin', 'PYTHONDONTWRITEBYTECODE': '1'}, stdout_path=folder / 'child.stdout.raw', stderr_path=folder / 'child.stderr.raw', receipt_path=folder / 'owner.json', qualification_seconds=20, cleanup_seconds=3)
        record['owner'] = owner
        require(policy.completed_owner(owner), 'original schema owner did not complete successfully')
        owner_raw = read(folder / 'owner.json', 4 << 20)
        saved_owner = json.loads(owner_raw, object_pairs_hook=admission.unique_object)
        require(digest(owner_raw) == owner['receipt_sha256'] and all((owner.get(key) == value for key, value in saved_owner.items())), 'original schema process owner receipt differs')
        native_raw = read(folder / 'native-result.json', 2 << 20)
        observed = json.loads(native_raw, object_pairs_hook=admission.unique_object)
        require(observed.get('schema') == NATIVE and observed.get('profile') == PROFILE and (observed.get('request_sha256') == digest(request_raw)) and (observed.get('core') == current.CORE) and (observed.get('catalog') == current.CATALOG) and (observed.get('passed') is True) and (observed.get('source_after') is True) and (observed.get('mappings_closed') is True) and (observed.get('cleanup_errors') == []) and (observed.get('budgets') == request['budgets']) and all((observed.get(key) is False for key in current.FALSE_BOUNDARIES)), 'current schema native observation is incomplete')

        class CurrentCalls:
            capture_file = staticmethod(selection.capture_file)
            ROLES = policy.OWNER_ROLES
        mutable = observer.reconcile_mutable_files(folder, observed, CurrentCalls)
        count = products.reconcile_compiled_result(folder, observed, CurrentCalls, transport, 'f0', workspace)
        require(count == 2 * PARTS + 2 and mutable == 2 * count, 'all original schema native products must reconcile')
        record.update(native_calls=count, mutable_storage_files=mutable)
        for index, row in enumerate(observed['observations']):
            raw = read(folder / ('call-' + str(index).zfill(3) + '.observation.json'), 65536)
            require(json.loads(raw, object_pairs_hook=admission.unique_object) == row, 'original schema call observation differs')
        from hepta.hia_agent_assembly import assemble_program
        bind_bodies(assemble_program(source).as_dict(), workspace, facts_raw, name)
        image = read(folder / 'compiled.elf', 8 << 20)
        abi = observed['result']['entry']
        packet, expected = bridge_relation(image, abi['callable_offset'])
        adapted, _receipt = stages.compile(output / 'owners', 'schema-bridge-' + name, bridge, packet)
        require(stages.images[adapted] == expected, 'actual HIA bridge changed the linked schema')
        require(extensions() == frozen_extensions and current.load_manifest()[1] == manifest_raw, 'schema helper source changed')
        for filename, raw, maximum in (('source.hepta', source, LIMIT), ('workspace.json', workspace, 8 << 20), ('partition.json', facts_raw, 2 << 20), ('request.json', request_raw, 65536), ('native-result.json', native_raw, 2 << 20), ('owner.json', owner_raw, 4 << 20)):
            require(read(folder / filename, maximum) == raw, 'original schema evidence changed')
        record.update(passed=True, owner_receipt=admission.pin(owner_raw), native_report=admission.pin(native_raw), entry=abi, linked_image=admission.pin(image), adapted_image=admission.pin(expected), original_outputs_reconciled_after_ECHILD=True, evidence_members=evidence_snapshot(folder))
        return adapted
    except BaseException as exc:
        primary = exc
        record['error'] = traceback.format_exc()
        raise
    finally:
        record['elapsed_seconds'] = time.monotonic() - started
        try:
            save(folder / 'component-result.json', canonical(record))
        except BaseException as exc:
            record['passed'] = False
            detail = 'component report retention: ' + repr(exc)
            if primary is not None:
                primary.add_note(detail)
            else:
                raise admission.SourceRefused(detail) from exc

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--child', required=True, type=Path)
    parser.add_argument('--request-sha256', required=True)
    args = parser.parse_args()
    child(args.child, args.request_sha256)
if __name__ == '__main__':
    main()
