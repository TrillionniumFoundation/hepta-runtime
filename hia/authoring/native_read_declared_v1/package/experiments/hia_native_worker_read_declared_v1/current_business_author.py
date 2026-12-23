"""Reproduce eight retained-read business roles against the exact cd85 implementation source.

Five complete business programs and two transport packers are produced from
captured current sources and ten explicitly retained historical authors. The
old Core7f author and its results remain independent compatibility evidence.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import json
from pathlib import Path
import sys
import tempfile
import time
ROOT = _package_context.current().core_root
if __package__ in (None, ''):
    sys.path.insert(0, str(ROOT))
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
from experiments.hia_native_worker_read_declared_v1 import current_profile as profile
from experiments.hia_native_worker_read_declared_v1 import current_request_author as request
from experiments.hia_native_worker_read_recovery_v1 import current_author as business
from experiments.hia_native_worker_read_recovery_v1 import stdio_author as stdio
HERE = Path(__file__).resolve().parent
RETAINED = _package_context.current().core_root / 'experiments' / 'hia_native_worker_read_recovery_v1'
PROFILE = 'declared-native-read-business-source-development-v1'
PROGRAM_NAMES = ('agent_read_page', 'agent_read_request', 'agent_journal_transport', 'agent_store_transport', 'agent_journal', 'retained_read_stdio_packer', 'agent_journal_stdio_packer')
DRIVERS = ('experiments/hia_native_worker_read_declared_v1/__init__.py', 'experiments/hia_native_worker_read_declared_v1/current_business_author.py', 'experiments/hia_native_worker_read_declared_v1/current_profile.py', 'experiments/hia_native_worker_read_declared_v1/CURRENT_CORE_PINS.json', 'experiments/hia_native_worker_read_declared_v1/current_request_author.py', 'experiments/hia_native_worker_read_declared_v1/CURRENT_REQUEST_SOURCE_PINS.json', 'experiments/hia_native_worker_read_recovery_v1/request_author.py', 'experiments/hia_native_worker_read_recovery_v1/REQUEST_SOURCE_PINS.json', 'experiments/hia_native_worker_read_recovery_v1/current_author.py', 'experiments/hia_native_worker_read_recovery_v1/SOURCE_PINS.json', 'experiments/hia_native_worker_read_recovery_v1/stdio_author.py', 'experiments/hia_native_worker_read_recovery_v1/STDIO_SOURCE_PINS.json', 'experiments/hia_native_worker_read_recovery_v1/__init__.py', 'experiments/hia_native_worker_release_recovery_v1/__init__.py')
require, canonical = (profile.require, profile.canonical)

def historical_inputs():
    original_raw = admission.read_regular(RETAINED / 'SOURCE_PINS.json')
    stdio_raw = admission.read_regular(RETAINED / 'STDIO_SOURCE_PINS.json')
    original = json.loads(original_raw, object_pairs_hook=admission.unique_object)
    transport = json.loads(stdio_raw, object_pairs_hook=admission.unique_object)
    old_core = {'commit': admission.CORE_COMMIT, 'tree': admission.CORE_TREE}
    old_source = {'commit': admission.HISTORICAL_COMMIT, 'tree': admission.HISTORICAL_TREE}
    require(original.get('schema') == business.SCHEMA and original.get('core') == old_core and (original.get('historical') == old_source) and (original.get('dependency') == business.DEPENDENCY) and (tuple(original.get('historical_files', {})) == business.HISTORICAL_FILES) and (original.get('programs') == list(business.PROGRAMS)) and (original.get('role_programs') == business.ROLE_PROGRAMS) and (original.get('journal_compatibility') == business.JOURNAL_COMPATIBILITY) and all((original.get(key) is False for key in ('whole_worker_release_qualified', 'ordinary_mcp_worker_qualified', 'subject_publication_authorized'))), 'retained business author identity differs')
    require(transport.get('schema') == stdio.SCHEMA and transport.get('core') == old_core and (transport.get('historical') == old_source) and (transport.get('role_modes') == stdio.ROLE_MODES) and (transport.get('journal_role') == stdio.JOURNAL_ROLE) and (tuple(transport.get('historical_files', {})) == stdio.TEMPLATES) and all((transport.get(key) is False for key in stdio.FALSE_BOUNDARIES)), 'retained transport author identity differs')
    pins = {**original['historical_files'], **transport['historical_files']}
    require(len(pins) == 10, 'closed business author source count differs')
    captured = {name: admission.capture(RETAINED / 'historical', name, pin) for name, pin in pins.items()}
    return (pins, captured, {'SOURCE_PINS.json': original_raw, 'STDIO_SOURCE_PINS.json': stdio_raw})

def generate(core_root, output, *, expected_programs=None):
    core_root, output = (_package_context.official_core(core_root).absolute(), _package_context.current().output_path(output).absolute())
    manifest, manifest_raw, baseline, current, request_retained = request.load_inputs(core_root)
    pins, retained, historical_manifests = historical_inputs()
    require(expected_programs is None or (type(expected_programs) is dict and set(expected_programs) == set(PROGRAM_NAMES)), 'complete explicit c245 business program pins required')
    drivers = {name: admission.read_regular(_package_context.mapped_source(ROOT, name)) for name in DRIVERS}
    reader = admission.read_regular(Path(admission.__file__))
    before = profile.capture_core(core_root, baseline)
    derived, adaptation = business.derive_journal(retained[business.JOURNAL], current[business.JOURNAL], current[business.CATALOG])
    selected = {**current, **retained, business.JOURNAL: derived}
    scope = {'__name__': 'captured_current_business_loader', '__file__': str(core_root / business.CAPTURE_AUTHOR)}
    exec(compile(current[business.CAPTURE_AUTHOR], scope['__file__'], 'exec'), scope)
    output.mkdir(mode=448)
    prefix_dir = output / 'prefixes'
    prefix_dir.mkdir(mode=448)
    started = time.monotonic()
    programs, prefixes, shapes = ({}, {}, {})
    template_scope, template_asts = stdio.template_namespace(retained[stdio.STDIO])
    with tempfile.TemporaryDirectory(prefix='hia-current-c245-business-authors-') as temporary:
        materialized = Path(temporary)
        for name, raw in selected.items():
            path = materialized / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream:
                stream.write(raw)
            path.chmod(420)
        guard = scope['CapturedAuthors'](materialized, selected, scope['ABSENT'])
        guard.install()
        try:
            from hepta.hia_agent_assembly import render_assembly, assemble_program
            from tools.generate_hia_agent_stdio import document, writes
            from tools.generate_hia_core_json_cli import LIMIT, source_program

            def emit(symbol, raw):
                value = assemble_program(raw).as_dict()
                require(render_assembly(value).encode() == raw, 'complete current business canonical roundtrip differs: ' + symbol)
                pin = {**admission.pin(raw), 'schema': value['schema'], 'functions': len(value['functions'])}
                if expected_programs is not None:
                    require(pin == expected_programs[symbol], 'complete current business program differs: ' + symbol)
                functions = value['functions']
                blocks = [block for function in functions for block in function['blocks']]
                shapes[symbol] = {'functions': len(functions), 'blocks': len(blocks), 'ops': sum((len(block['ops']) for block in blocks)), 'max_function_blocks': max((len(function['blocks']) for function in functions))}
                with (output / (symbol + '.hepta')).open('xb') as stream:
                    stream.write(raw)
                programs[symbol] = pin
            for symbol, (name, factory) in business.PROGRAMS.items():
                module = __import__(name, fromlist=['*'])
                value = getattr(module, factory)()
                value = value if factory == 'document' else module.document(value, symbol)
                emit(symbol, render_assembly(value).encode())
            helpers = source_program()
            body, transport_prefixes = stdio.closed_packer_source(template_scope, writes=writes, helper_source=helpers, limit=LIMIT)
            emit('retained_read_stdio_packer', render_assembly(document(body, 'retained_read_stdio_packer')).encode())
            journal_raw, prefix, holes, journal_asts = stdio.journal_source(retained[stdio.JOURNAL], template_scope, render_assembly=render_assembly, document=document, writes=writes, helper_source=helpers, limit=LIMIT)
            emit('agent_journal_stdio_packer', journal_raw)
            for role, mode in stdio.ROLE_MODES.items():
                prefix_raw, call = transport_prefixes[mode]
                with (prefix_dir / (role + '.bin')).open('xb') as stream:
                    stream.write(prefix_raw)
                prefixes[role] = {'mode': mode, 'prefix': admission.pin(prefix_raw), 'calls': [call], 'images': [business.ROLE_PROGRAMS[role]]}
            with (prefix_dir / (stdio.JOURNAL_ROLE + '.bin')).open('xb') as stream:
                stream.write(prefix)
            prefixes[stdio.JOURNAL_ROLE] = {'mode': 'journal-two-image-v1', 'prefix': admission.pin(prefix), 'calls': list(holes), 'images': ['agent_journal', 'agent_journal_transport']}
            loaded = {name: admission.pin(selected[name]) for name in sorted(set(guard.module_paths.values()))}
            opened = sorted(guard.opened_inputs)
        finally:
            guard.active = False
            sys.meta_path.remove(guard)
        for name, raw in selected.items():
            require(admission.read_regular(materialized / name) == raw, 'captured business author changed: ' + name)
    for name, pin in manifest['current_files'].items():
        require(admission.capture(core_root, name, pin) == current[name], 'current business input changed')
    for name, pin in manifest['historical_files'].items():
        require(admission.capture(RETAINED / 'historical', name, pin) == request_retained[name], 'current request profile dependency changed')
    for name, pin in pins.items():
        require(admission.capture(RETAINED / 'historical', name, pin) == retained[name], 'retained business input changed')
    for name, raw in drivers.items():
        require(admission.read_regular(_package_context.mapped_source(ROOT, name)) == raw, 'current business driver changed')
    require(profile.capture_core(core_root, baseline) == before and admission.read_regular(HERE / 'CURRENT_REQUEST_SOURCE_PINS.json') == manifest_raw and (admission.read_regular(Path(admission.__file__)) == reader), 'complete current business source boundary changed')
    report = {'schema': 'hepta.hia.current-native-read-business-author-replay.v2', 'profile': PROFILE, 'status': 'DECLARED_BUSINESS_SOURCES_REPRODUCED', 'core': profile.CORE, 'catalog': profile.CATALOG, 'complete_core_source_files': len(before), 'complete_core_snapshot': admission.pin(canonical(before)), 'current_author_inputs': {name: admission.pin(raw) for name, raw in current.items()}, 'current_mcp_author_source_count': 220, 'retained_author_inputs': {name: admission.pin(raw) for name, raw in retained.items()}, 'request_profile_dependencies': {name: admission.pin(raw) for name, raw in request_retained.items()}, 'historical_input_manifests': {name: admission.pin(raw) for name, raw in historical_manifests.items()}, 'driver_sources': {name: admission.pin(raw) for name, raw in drivers.items()}, 'source_reader': admission.pin(reader), 'current_input_manifest': admission.pin(manifest_raw), 'journal_compatibility': adaptation, 'programs': programs, 'program_shapes': shapes, 'role_programs': business.ROLE_PROGRAMS, 'role_modes': stdio.ROLE_MODES, 'role_prefixes': prefixes, 'original_template_asts': template_asts, 'original_journal_template_asts': journal_asts, 'loaded_author_sources': loaded, 'opened_author_inputs': opened, 'native_target_entries': 0, 'source_after': True, 'frozen_programs_checked': expected_programs is not None, 'source_generation_only': True, 'elapsed_seconds': time.monotonic() - started, **{key: False for key in profile.FALSE_BOUNDARIES}}
    with (output / 'REPORT.json').open('xb') as stream:
        stream.write(canonical(report))
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-source-root', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--expected-programs', type=Path)
    args = parser.parse_args()
    expected = None if args.expected_programs is None else json.loads(admission.read_regular(args.expected_programs), object_pairs_hook=admission.unique_object)
    report = generate(args.core_source_root, args.output, expected_programs=expected)
    print(json.dumps({'programs': len(report['programs']), 'roles': len(report['role_programs']), 'native_target_entries': 0, 'source_after': report['source_after']}, sort_keys=True))
if __name__ == '__main__':
    main()
