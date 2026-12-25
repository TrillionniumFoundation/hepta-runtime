"""Source-built retained Read carrier in the exact current declared Core domain.

The four complete HIA descriptor flows and native final link remain explicit.
This component grants no cold, installation, provider or recovery authority.
Ordinary pipe stdin is not silently adapted into the sealed descriptor ABI.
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
import sys
import time
import traceback
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
from hia_native_worker_read_declared_v1 import current_profile as current
from experiments.hia_native_worker_read_recovery_v1.build_store import NativeStages, save, LIMITS, CAPACITY
from experiments.hia_native_worker_read_recovery_v1.compile_programs import B3_BYTES, B3_SHA256, B3_SOURCE, B3_SOURCE_PIN
ROOT, HERE = (_package_context.current().core_root, Path(__file__).resolve().parent)
RETAINED = _package_context.current().core_root / 'experiments' / 'hia_native_worker_read_recovery_v1'
HISTORICAL = RETAINED / 'historical'
PROFILE = 'declared-native-read-carrier-development-v1'
MANIFEST_PIN = {'bytes': 8314, 'sha256': '8bef3b8ab69d364a2908b06d7db2dc054a30ca3be114bde1fe701614147d1d4c'}
ORIGINAL_MANIFEST_PIN = {'bytes': 8183, 'sha256': 'edd1992d35c65fa7f781cf0ee20b7c94aaa2514e2562f243956c229f4857aae7'}
HISTORICAL_CORE = {'commit': 'ce8a38df1f242d2edd655f60a881c7651f010faf', 'tree': '8260f8491b69845f07695124c5d9a9b818b0efc0'}
FLOW_ORDER = ('read', 'read-store', 'cost', 'read-external')
ROLE_NAMES = ('hia-worker-admit', 'hia-worker-journal-call', 'hia-agent-worker-arguments', 'hia-agent-mcp-input-schema', 'hia-agent-journal-read-workflow', 'hia-agent-journal', 'hia-agent-read-carrier', 'hia-agent-store', 'hia-agent-store-ready', 'hia-agent-read-effect', 'hia-agent-read-request', 'hia-agent-read-page', 'hia-worker-data', 'hia-artifact', 'hia-agent-store-unique', 'hia-worker-response', 'hia-agent-mcp-response-schema', 'hia-agent-journal-cost', 'hia-worker-terminal')
ROLE_AUTHOR = 'tools/generate_hia_read_capsule.py'
FINAL_SOURCE = 'examples/hia_bootstrap/worker_read_release_packer.hepta'
FINAL_ADAPTER = 'tools/hia_worker_read_entry.S'
FLOW_MAGIC, FINAL_MAGIC = (b'HIADPK01', b'HIARLF01')
FALSE_BOUNDARIES = (*current.FALSE_BOUNDARIES, 'native_carrier_qualified')
DRIVERS = (*('experiments/hia_native_worker_read_declared_v1/' + name for name in ('__init__.py', 'build_carrier.py', 'current_profile.py', 'CURRENT_CORE_PINS.json', 'CARRIER_SOURCE_PINS.json', 'schema_modules.py', 'schema_contract.py', 'GENERATED_PROGRAMS.json')), *('experiments/hia_native_worker_read_recovery_v1/' + name for name in ('__init__.py', 'build_store.py', 'compile_programs.py', 'current_author.py', 'CARRIER_SOURCE_PINS.json')), 'experiments/hia_native_worker_release_recovery_v1/__init__.py', 'experiments/hia_native_worker_release_recovery_v1/source_admission.py')
EXTENSIONS = DRIVERS
ENTRY_MODULES = ('hia_native_worker_read_declared_v1.build_carrier', 'hia_native_worker_read_declared_v1.schema_modules', 'tools.hia_native_adapter_binding', 'tools.build_hia_agent_batch_commit', 'tools.qualify_hia_selfhost', 'tools.qualify_hia_selfhost_cli', 'hepta.hia_agent_assembly', 'hepta.hia_json_preflight_native')
require, canonical = (current.require, current.canonical)

def flow_paths(role):
    require(role in FLOW_ORDER, 'closed current carrier flow required')
    base = 'examples/hia_bootstrap/worker_' + role.replace('-', '_') + '_flow'
    return (base + '.hepta', base + '_packer.hepta', 'examples/hia_bootstrap/release_stage_read_adapters/' + role + '.S')

def source_names():
    return tuple(sorted({ROLE_AUTHOR, FINAL_SOURCE, FINAL_ADAPTER, *(path for role in FLOW_ORDER for path in flow_paths(role))}))

def load_inputs():
    raw = admission.read_regular(_package_context.package_input(HERE, 'CARRIER_SOURCE_PINS.json'))
    require(admission.pin(raw) == MANIFEST_PIN, 'carrier source manifest bytes differ')
    value = json.loads(raw, object_pairs_hook=admission.unique_object)
    require(canonical(value) == raw and value.get('schema') == 'hepta.hia.declared-retained-carrier-sources.v1' and (value.get('profile') == PROFILE) and (value.get('core') == current.CORE) and (value.get('catalog') == current.CATALOG) and (value.get('historical') == HISTORICAL_CORE) and (value.get('flow_order') == list(FLOW_ORDER)) and (value.get('role_names') == list(ROLE_NAMES)) and (set(value.get('retained_files', {})) == set(source_names())) and (value.get('historical_receipts_consumed') is False) and (value.get('historical_full_worker_authority_selected') is False) and all((value.get(key) is False for key in current.FALSE_BOUNDARIES)), 'carrier current/retained source or capability inventory differs')
    prior_raw = admission.read_regular(RETAINED / 'CARRIER_SOURCE_PINS.json')
    require(admission.pin(prior_raw) == ORIGINAL_MANIFEST_PIN and value.get('retained_template_manifest') == ORIGINAL_MANIFEST_PIN, 'original carrier template manifest changed')
    prior = json.loads(prior_raw, object_pairs_hook=admission.unique_object)
    require(all((value[field] == prior[field] for field in ('historical', 'flow_order', 'role_names', 'retained_files', 'original_programs', 'adapter_bindings'))), 'current carrier source replaced an original program or binding')
    return (value, raw)

def source_plan():
    from hepta.hia_agent_assembly import assemble_program
    from tools.hia_native_adapter_binding import read_adapter_binding
    manifest, raw = load_inputs()
    sources = {name: admission.capture(HISTORICAL, name, pin) for name, pin in manifest['retained_files'].items()}
    tree = ast.parse(sources[ROLE_AUTHOR])
    nodes = [node.value for node in tree.body if isinstance(node, ast.Assign) and any((isinstance(target, ast.Name) and target.id == 'ROLES' for target in node.targets))]
    require(len(nodes) == 1 and ast.literal_eval(nodes[0]) == ROLE_NAMES, 'original private descriptor role order differs')
    programs, bindings = ({}, {})
    for name, source in sources.items():
        if not name.endswith('.hepta'):
            continue
        program = assemble_program(source)
        data = program.as_dict()
        shape = {'functions': len(data['functions']), 'blocks': sum((len(fn['blocks']) for fn in data['functions'])), 'max_function_blocks': max((len(fn['blocks']) for fn in data['functions'])), 'schema': data['schema'], 'canonical_core_sha256': program.sha256}
        require(0 < shape['functions'] <= 128 and 0 < shape['blocks'] <= 1536, 'original compiler function/block capacity exceeded')
        programs[name] = shape
    for role in (*FLOW_ORDER, 'release'):
        if role == 'release':
            packer, adapter, count = (FINAL_SOURCE, FINAL_ADAPTER, 4)
        else:
            _policy, packer, adapter = flow_paths(role)
            count = 1
        digest, size, holes = read_adapter_binding(sources[packer], sources[adapter], calls=count)
        bindings[role] = {'adapter_sha256': digest.hex(), 'bytes': size, 'holes': list(holes), 'source_sha256': admission.pin(sources[adapter])['sha256']}
    require(programs == manifest['original_programs'] and bindings == manifest['adapter_bindings'], 'original HIA Core or platform binding differs')
    return (manifest, raw, sources, programs, bindings)

def entry_modules():
    modules = {name: importlib.import_module(name) for name in ENTRY_MODULES}
    for name, module in modules.items():
        require(getattr(module, '__file__', None) == str(_package_context.mapped_input(ROOT, (_package_context.current().module_source(name) if name == _package_context.current().module_prefix or name.startswith(_package_context.current().module_prefix + '.') else name.replace('.', '/') + '.py'))), 'carrier public entry came from a different source: ' + name)
    require(modules['tools.qualify_hia_selfhost'].NATIVE_OBSERVER is None, 'carrier component uses the original fixed child observer')
    return modules

def imported_sources(baseline, frozen):
    from hia_native_worker_read_declared_v1.schema_modules import current_imports
    return current_imports(baseline, frozen)

def preflight():
    baseline, baseline_raw = current.load_manifest()
    before = current.capture_core(ROOT, baseline)
    manifest, raw, sources, programs, bindings = source_plan()
    frozen = {name: admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}
    entry_modules()
    loaded = imported_sources(baseline, frozen)
    require(current.capture_core(ROOT, baseline) == before and current.load_manifest()[1] == baseline_raw and (source_plan() == (manifest, raw, sources, programs, bindings)), 'complete current/retained carrier source changed')
    for name, pin in frozen.items():
        require(admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) == pin, 'carrier extension changed')
    return {'schema': 'hepta.hia.declared-carrier-import-preflight.v1', 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'historical': HISTORICAL_CORE, 'complete_core_source_files': len(before), 'retained_source_files': len(sources), 'retained_source_manifest': admission.pin(raw), 'entry_modules': list(ENTRY_MODULES), 'loaded_repository_sources': loaded, 'programs': programs, 'adapter_bindings': bindings, 'role_names': list(ROLE_NAMES), 'flow_order': list(FLOW_ORDER), 'native_target_entries': 0, 'passed': True, 'source_after': True, **{key: False for key in FALSE_BOUNDARIES}}

def flow_frame(policy):
    require(type(policy) is bytes and 0 < len(policy) <= CAPACITY - 16, 'complete bounded carrier policy required')
    return FLOW_MAGIC + struct.pack('<Q', len(policy)) + policy

def final_frame(images):
    from tools.hia_native_adapter_binding import elf_header
    from tools.qualify_hia_selfhost_cli import inspect_executable
    require(type(images) is dict and tuple(images) == FLOW_ORDER, 'all four original carrier entries in their original order are required')
    bodies = {}
    header = len(elf_header())
    for role, image in images.items():
        require(type(image) is bytes and header < len(image) <= CAPACITY, 'complete carrier flow ELF required')
        facts = inspect_executable(image)
        require(facts['entry'] == 4194304 + header and (not facts['dynamic_loader']), 'carrier flow entry or dynamic loader differs')
        bodies[role] = image[header:]
    frame = FINAL_MAGIC + struct.pack('<4Q', *(len(b) for b in bodies.values())) + b''.join(bodies.values())
    require(len(frame) <= CAPACITY, 'complete carrier link frame exceeds original capacity')
    return (frame, bodies)

def binding(record):
    return (bytes.fromhex(record['adapter_sha256']), record['bytes'], tuple(record['holes']))

def negative_call(stages, output, label, program, source, capacity, expected):
    """Use the original bounded child for refusal and no-space observations."""
    from tools.qualify_hia_selfhost import invoke
    program = Path(program)
    require(program in stages.images and admission.read_regular(program) == stages.images[program], 'carrier refusal predecessor changed')
    receipt, observed = invoke(output, label, program, source, capacity=capacity)
    raw_program = stages.images[program]
    expected_limits = {**LIMITS, 'output_capacity': capacity}
    require(type(receipt) is dict and receipt.get('status') == 'returned' and (receipt.get('format') == 'flat-x86-64') and (receipt.get('case') == label) and (type(receipt.get('abi_status')) is int) and (receipt['abi_status'] == 0) and (type(receipt.get('core_u32')) is int) and (receipt['core_u32'] == expected) and (type(receipt.get('result_u64')) is int) and (receipt['result_u64'] == expected) and (receipt.get('return_encoding') == 'zero-extended-u32') and (receipt.get('source_unchanged') is True) and (receipt.get('artifact_sha256') == receipt.get('image_sha256') == admission.pin(raw_program)['sha256']) and (type(receipt.get('input_bytes')) is int) and (receipt['input_bytes'] == len(source)) and (receipt.get('input_sha256') == receipt.get('source_sha256') == admission.pin(source)['sha256']) and (receipt.get('runner_sha256') == stages.runner) and (type(receipt.get('limits')) is dict) and (receipt['limits'] == expected_limits) and all((type(receipt['limits'][key]) is type(value) for key, value in expected_limits.items())) and (type(receipt.get('wall_elapsed_ns')) is int) and (receipt['wall_elapsed_ns'] > 0) and (type(receipt.get('forbidden_compiler_modules_loaded')) is list) and (receipt['forbidden_compiler_modules_loaded'] == []) and (type(observed) is bytes) and (observed == b'\xa5' * capacity) and (receipt.get('output_sha256') == admission.pin(observed)['sha256']), 'carrier original refusal/result/full-buffer relation differs')
    suffixes = ('.input.bin', '.output.bin', '.request.json', '.stdout.log', '.stderr.log', '.receipt.json')
    saved = {suffix: admission.read_regular(output / (label + suffix), max_bytes=CAPACITY) for suffix in suffixes}
    child = json.loads(saved['.stdout.log'], object_pairs_hook=admission.unique_object)
    additions = {'case', 'input_sha256', 'input_bytes', 'artifact_sha256', 'format', 'runner_sha256', 'wall_elapsed_ns'}
    require(saved['.input.bin'] == source and saved['.output.bin'] == observed and (saved['.stderr.log'] == b'') and (type(child) is dict) and (set(receipt) == set(child) | additions) and all((receipt.get(name) == value for name, value in child.items())) and (json.loads(saved['.receipt.json'], object_pairs_hook=admission.unique_object) == receipt), 'carrier original refusal receipt bytes differ')
    request = json.loads(saved['.request.json'], object_pairs_hook=admission.unique_object)
    require(request == {'format': 'flat-x86-64', 'image': str(program), 'image_sha256': admission.pin(raw_program)['sha256'], 'source': str(output / (label + '.input.bin')), 'source_sha256': admission.pin(source)['sha256'], 'capacity': capacity, 'workspace_size': CAPACITY, 'workspace_fill': 0, 'output': str(output / (label + '.output.bin'))}, 'carrier refusal request differs')
    stages.retained.update({output / (label + suffix): raw for suffix, raw in saved.items()})
    return {'case': label, 'expected_core_u32': expected, 'output_bytes': capacity, 'original_wall_limit_seconds': 20, 'receipt': receipt, 'members': {label + suffix: admission.pin(raw) for suffix, raw in saved.items()}}

def startup_refusals(executable, output):
    """Observe missing roles and ordinary pipe stdin being refused by the real ELF."""
    output.mkdir(mode=448)
    cases = (('missing-external-roles', [], b'', b'native HIA Read Store transport refused\n'), ('missing-read-roles', ['--worker-read'], b'', b'native HIA Read Worker transport refused\n'), ('missing-store-roles', ['--own-store'], b'', b'native HIA Read Store transport refused\n'), ('missing-cost-roles', ['--own-cost'], b'', b'native HIA Worker cost transport refused\n'), ('unknown-mode', ['--unknown-mode'], b'', b'native HIA Read Store transport refused\n'), ('ordinary-pipe-is-not-sealed-request', ['--worker-read', '/unopened-state', '/unopened-objects', '3'] + ['4'] * 19, b'{}', b'native HIA Read Worker transport refused\n'))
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
            require(result.returncode == 4 and stdout == b'' and (stderr == diagnostic), 'carrier original entry refusal differs: ' + label)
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
                    primary.add_note('Carrier process evidence: ' + detail)
                else:
                    raise admission.SourceRefused(detail) from errors[0][1]
    return records

def build(core_root, compiler, output):
    core_root, compiler, output = (Path(p).absolute() for p in (core_root, compiler, output))
    require(core_root == ROOT, 'carrier component requires its own complete current source tree')
    baseline, baseline_raw = current.load_manifest()
    before = current.capture_core(ROOT, baseline)
    manifest, manifest_raw, sources, programs, bindings = source_plan()
    compiler_raw = admission.read_regular(compiler, max_bytes=B3_BYTES)
    require(admission.pin(compiler_raw) == {'bytes': B3_BYTES, 'sha256': B3_SHA256} and before[B3_SOURCE] == B3_SOURCE_PIN, 'retained B3 or current source differs')
    drivers = {name: admission.read_regular(_package_context.mapped_input(ROOT, name)) for name in DRIVERS}
    frozen = {name: admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}
    reader = admission.read_regular(Path(admission.__file__))
    output.mkdir(mode=448)
    stages = NativeStages(compiler, compiler_raw, before['tools/hia_selfhost_child.py']['sha256'])
    report = {'schema': 'hepta.hia.declared-native-carrier-development-build.v1', 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'historical': HISTORICAL_CORE, 'source_manifest': admission.pin(manifest_raw), 'retained_B3': admission.pin(compiler_raw), 'fresh_cold_campaign': None, 'retained_source_files': {name: admission.pin(raw) for name, raw in sources.items()}, 'driver_sources': {name: admission.pin(raw) for name, raw in drivers.items()}, 'programs': programs, 'adapter_bindings': bindings, 'role_names': list(ROLE_NAMES), 'flow_order': list(FLOW_ORDER), 'phase': 'source-import-preflight', 'passed': False, 'ordinary_pipe_abi_supported': False, 'all_role_images_included': False, 'original_cold_builder_called': False, **{key: False for key in FALSE_BOUNDARIES}}
    started, primary = (time.monotonic(), None)
    retained = {}
    try:
        report['source_import_preflight'] = preflight()
        from tools.hia_native_adapter_binding import verify_adapter
        from tools.build_hia_agent_batch_commit import verify_placement
        from tools.qualify_hia_selfhost_cli import inspect_executable
        directory = output / 'native-stages'
        directory.mkdir(mode=448)
        images, packers, frames = ({}, {}, {})
        report['phase'] = 'native-flows'
        for role in FLOW_ORDER:
            policy_source, packer_source, _adapter = flow_paths(role)
            policy, _ = stages.compile(directory, role + '-policy', compiler, sources[policy_source])
            packer, _ = stages.compile(directory, role + '-packer', compiler, sources[packer_source])
            frame = flow_frame(stages.images[policy])
            path, _ = stages.compile(directory, role + '-pack', packer, frame, output_extension='.elf')
            verify_adapter(stages.images[path], stages.images[policy], binding(bindings[role]), entries=(0,))
            images[role], packers[role], frames[role] = (stages.images[path], packer, frame)
        report['flow_executables'] = {role: admission.pin(raw) for role, raw in images.items()}
        report['phase'] = 'native-final-link'
        final_packer, _ = stages.compile(directory, 'read-release-packer', compiler, sources[FINAL_SOURCE])
        frame, bodies = final_frame(images)
        final_path, _ = stages.compile(directory, 'read-release-pack', final_packer, frame, output_extension='.elf')
        binary = stages.images[final_path]
        verify_placement(binary, binding(bindings['release']), bodies, instructions=(b'\xe9',) * 4)
        require(len(stages.calls) == 14, 'complete original carrier stage inventory differs')
        executable = output / 'hia-agent-read-carrier'
        save(executable, binary, 320)
        retained[executable] = binary
        report.update(executable={'path': str(executable), **admission.pin(binary)}, inspection=inspect_executable(binary), full_flow_and_final_placement_checked=True)
        report['phase'] = 'bounded-native-packer-refusals'
        refusals = output / 'packer-refusals'
        refusals.mkdir(mode=448)
        packers['release'], frames['release'] = (final_packer, frame)
        report['packer_refusals'] = []
        for role, packer in packers.items():
            report['packer_refusals'].append(negative_call(stages, refusals, role + '-empty', packer, b'', CAPACITY, 4294967295))
            report['packer_refusals'].append(negative_call(stages, refusals, role + '-small-output', packer, frames[role], 1, 4294967294))
        require(len(report['packer_refusals']) == 10, 'complete native packer refusal inventory differs')
        report['phase'] = 'actual-entry-refusals'
        report['startup_refusals'] = startup_refusals(executable, output / 'startup-refusals')
        require(len(report['startup_refusals']) == 6, 'complete entry refusal inventory differs')
        report.update(passed=True, phase='completed')
    except BaseException as exc:
        primary = exc
        report.update(passed=False, error=traceback.format_exc())
        raise
    finally:
        failures = []
        try:
            stages.recheck()
            require(current.capture_core(ROOT, baseline) == before and current.load_manifest()[1] == baseline_raw and (source_plan() == (manifest, manifest_raw, sources, programs, bindings)), 'complete current/retained carrier source changed')
            for name, raw in drivers.items():
                require(admission.read_regular(_package_context.mapped_input(ROOT, name)) == raw, 'carrier driver changed')
            require(admission.read_regular(Path(admission.__file__)) == reader, 'carrier bounded source reader changed')
            for path, raw in retained.items():
                require(admission.read_regular(path) == raw, 'carrier executable changed')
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
                primary.add_note('Carrier cleanup/source observations: ' + detail)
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
        require(args.core_source_root is args.compiler is args.output is None, 'preflight has no native inputs')
        print(canonical(preflight()).decode(), end='')
        return
    require(args.core_source_root is not None and args.compiler is not None and (args.output is not None), 'all current carrier build inputs required')
    report = build(args.core_source_root, args.compiler, args.output)
    print(json.dumps({key: report[key] for key in ('passed', 'phase', 'native_compile_or_pack_calls', 'source_after', 'mappings_closed')}, sort_keys=True))
if __name__ == '__main__':
    main()
