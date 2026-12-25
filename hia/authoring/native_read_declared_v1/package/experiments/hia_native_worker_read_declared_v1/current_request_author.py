"""Author the eight request roles against the exact current Core and catalog.

The retained request policy and transport templates are explicit generation
inputs. Current registry input schemas are generated in full, without replacing
the old fixture or borrowing a legacy/native/whole-Worker qualification.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import ast
import copy
import json
from pathlib import Path
import struct
import sys
import tempfile
import time
ROOT = _package_context.current().core_root
if __package__ in (None, ''):
    sys.path.insert(0, str(ROOT))
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
from experiments.hia_native_worker_read_recovery_v1 import current_author
from hia_native_worker_read_declared_v1 import current_profile
from experiments.hia_native_worker_read_recovery_v1.request_author import WORKER, STDIO, FILTER, MCP_MANIFEST, HISTORICAL, PROGRAMS, ROLE_PROGRAMS, ROLE_MODES, MODES, STDIO_FUNCTIONS, FILTER_FUNCTIONS, derive_worker_request, template_namespace, validate_prefix, closed_packer_source, named, ast_pin
HERE = Path(__file__).resolve().parent
RETAINED = _package_context.current().core_root / 'experiments' / 'hia_native_worker_read_recovery_v1'
PROFILE = current_profile.PROFILE
FALSE_BOUNDARIES = current_profile.FALSE_BOUNDARIES
require = current_profile.require
canonical = current_profile.canonical
CURRENT_SOURCE_EXTENSIONS = ('hepta/hia_producer_scope_state.py', 'hepta/hia_assembly_native_profile.py', 'hepta/hia_core_upgrade.py', 'hepta/hia_macos_scalar_profile.py')

def load_inputs(core_root):
    baseline, baseline_raw = current_profile.load_manifest()
    raw = admission.read_regular(HERE / 'CURRENT_REQUEST_SOURCE_PINS.json')
    manifest = json.loads(raw, object_pairs_hook=admission.unique_object)
    original = json.loads(admission.read_regular(RETAINED / 'REQUEST_SOURCE_PINS.json'), object_pairs_hook=admission.unique_object)
    require(canonical(manifest) == raw and manifest.get('schema') == 'hepta.hia.current-native-read-request-authors.v2' and (manifest.get('profile') == PROFILE) and (manifest.get('core') == current_profile.CORE) and (manifest.get('current_core_manifest') == admission.pin(baseline_raw)) and (manifest.get('catalog') == current_profile.CATALOG) and (manifest.get('historical') == original['historical']) and (manifest.get('historical_files') == original['historical_files']) and (tuple(manifest.get('historical_files', {})) == tuple(sorted(HISTORICAL))) and (manifest.get('programs') == list(PROGRAMS)) and (manifest.get('role_programs') == ROLE_PROGRAMS) and (manifest.get('role_modes') == ROLE_MODES) and (manifest.get('historical_full_worker_authority_selected') is False) and (set(manifest.get('current_files', {})) == set(original['current_files']) | set(CURRENT_SOURCE_EXTENSIONS)) and all((manifest.get(key) is False for key in FALSE_BOUNDARIES)), 'current request source profile differs')
    require(len(manifest['current_files']) == 229, 'current request author input count differs')
    require(set(CURRENT_SOURCE_EXTENSIONS).isdisjoint(original['current_files']), 'additional request sources overlap retained input domain')
    for name, pin in manifest['current_files'].items():
        require(baseline['core_files'].get(name) == pin, 'request source is outside current Core')
    current = {name: admission.capture(core_root, name, pin) for name, pin in manifest['current_files'].items()}
    mcp = json.loads(current[MCP_MANIFEST], object_pairs_hook=admission.unique_object)
    require(mcp['source_file_count'] == 222 and len(mcp['files']) == 222 and set(mcp['files']).issubset(current), 'current MCP author domain differs')
    for name, pin in mcp['files'].items():
        require(admission.pin(current[name]) == {key: pin[key] for key in ('bytes', 'sha256')} and pin['mode'] == 420, 'current MCP author source pin differs')
    require(admission.pin(current[current_author.CATALOG]) == current_profile.CATALOG, 'request schema does not use the exact current catalog')
    retained = {name: admission.capture(RETAINED / 'historical', name, manifest['historical_files'][name]) for name in HISTORICAL}
    return (manifest, raw, baseline, current, retained)

def qualify(core_root, output):
    core_root, output = (_package_context.official_core(core_root), _package_context.current().output_path(output))
    manifest, manifest_raw, baseline, current, retained = load_inputs(core_root)
    before = current_profile.capture_core(core_root, baseline)
    driver = admission.read_regular(HERE / 'current_request_author.py')
    derived, adaptation = derive_worker_request(retained[WORKER])
    adaptation = {**adaptation, 'profile': PROFILE}
    selected = {**current, WORKER: derived}
    capture_scope = {'__name__': 'captured_request_author_loader', '__file__': str(core_root / current_author.CAPTURE_AUTHOR)}
    exec(compile(current[current_author.CAPTURE_AUTHOR], str(core_root / current_author.CAPTURE_AUTHOR), 'exec'), capture_scope)
    output.mkdir(mode=448)
    prefix_dir = output / 'prefixes'
    prefix_dir.mkdir(mode=448)
    programs, prefixes, template_asts, source_fixtures = ({}, {}, {}, {})
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix='hia-current-request-authors-') as temporary:
        materialized = Path(temporary)
        for name, data in selected.items():
            target = materialized / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb') as stream:
                stream.write(data)
            target.chmod(420)
        guard = capture_scope['CapturedAuthors'](materialized, selected, capture_scope['ABSENT'])
        guard.install()
        try:
            from hepta.hia_agent_assembly import render_assembly, assemble_program
            from tools import generate_hia_worker_request as worker
            from tools import generate_hia_agent_schema as schema
            from tools import generate_hia_agent_stdio as stdio
            from tools.generate_hia_core_json_cli import source_program as core_helpers
            from tools.generate_hia_elf_linker import SOURCE as link_helpers
            reference_scope = {'__name__': 'current_worker_byte_helper_reference', '__file__': str(materialized / WORKER)}
            exec(compile(current[WORKER], 'current-original:' + WORKER, 'exec'), reference_scope)
            require(worker.hash_program() == reference_scope['hash_program'](), 'retained request does not use the exact current byte helper')
            request_source = worker.source_program()
            require('word_load(' not in request_source and 'word_store(' not in request_source, 'request source still contains an unexpanded word operation')
            frame_helper = copy.deepcopy(named(request_source, 'frame_word'))
            frame_helper.name = 'read_word'
            current_frame = named(core_helpers(), 'read_word')
            require(ast.dump(frame_helper, include_attributes=False) == ast.dump(current_frame, include_attributes=False), 'terminal frame word differs from the exact current byte helper')
            adaptation['current_frame_word_helper'] = ast_pin(current_frame)
            adaptation['current_byte_helper'] = admission.pin(worker.hash_program().encode())
            adaptation['current_byte_helper_author'] = admission.pin(current[WORKER])
            catalog = current[current_author.CATALOG]
            documents = {'worker_request': worker.document(), 'agent_schema': schema.document(catalog, profile='input'), 'agent_response_schema': schema.document(catalog, profile='response')}
            native_filter, filter_asts = template_namespace(retained[FILTER], FILTER_FUNCTIONS, extra={'LINK_SOURCE': link_helpers})
            require(native_filter['WORKER_FILTER_MAGIC'] == int.from_bytes(b'HIAWRF01', 'little') and native_filter['WORKER_WORKSPACE_BYTES'] == 64 + 262144 * 56 + (8 << 20) + 16384, 'Worker admission transport dimensions differ')
            stdio_scope, stdio_asts = template_namespace(retained[STDIO], STDIO_FUNCTIONS, extra={'WORKER_WORKSPACE_BYTES': native_filter['WORKER_WORKSPACE_BYTES'], 'WORKER_PRIVATE_BYTES': native_filter['WORKER_PRIVATE_BYTES']})
            require(stdio_scope['MAGIC'] == int.from_bytes(b'HIAMCPK1', 'little') and (stdio_scope['TERMINAL_MODE'], stdio_scope['SCHEMA_MODE'], stdio_scope['WORKER_DATA_MODE'], stdio_scope['WORKER_RESPONSE_MODE'], stdio_scope['WORKER_JOURNAL_MODE'], stdio_scope['WORKER_ARGUMENTS_MODE']) == MODES, 'request transport mode vocabulary differs')
            text, modes = closed_packer_source(stdio_scope, writes=stdio.writes, helpers=core_helpers(), limit=1 << 20)
            documents['retained_request_stdio_packer'] = stdio.document(text, 'retained_request_stdio_packer')
            prefix, holes = native_filter['template'](worker_request=True, workspace_bytes=native_filter['WORKER_WORKSPACE_BYTES'])
            prefix, hole = validate_prefix(prefix, holes)
            filter_source = native_filter['source_program'](magic=native_filter['WORKER_FILTER_MAGIC'], image_template=(prefix, (hole,)), workspace_bytes=native_filter['WORKER_WORKSPACE_BYTES'], worker_request=True)
            documents['worker_request_filter_packer'] = stdio.document(filter_source, 'worker_request_filter_packer')
            for symbol in PROGRAMS:
                document = documents[symbol]
                require(document['schema'] == 'hepta.hia.program.v8', 'request source has a different Core version')
                encoded = render_assembly(document).encode()
                canonical_document = assemble_program(encoded).as_dict()
                require(render_assembly(canonical_document).encode() == encoded, 'request program canonical roundtrip differs')
                forbidden = {'buffer.load.u64.le', 'buffer.store.u64.le', 'borrow.load.u64.le', 'borrow.store.u64.le'}
                operations = {op['op'] for fn in canonical_document['functions'] for block in fn['blocks'] for op in block['ops']}
                require(not operations.intersection(forbidden), 'request word operations are not expanded')
                if symbol in ('agent_schema', 'agent_response_schema'):
                    original_source = current['examples/hia_bootstrap/' + symbol + '.hepta']
                    source_fixtures[symbol] = {'retained_fixture': admission.pin(original_source), 'generated': admission.pin(encoded), 'complete_bytes_equal': encoded == original_source, 'fixture_relabelled': False}
                    if symbol == 'agent_response_schema':
                        require(encoded == original_source, 'current response schema differs from its complete generated fixture')
                (output / (symbol + '.hepta')).write_bytes(encoded)
                programs[symbol] = {**admission.pin(encoded), 'schema': document['schema'], 'functions': len(document['functions'])}
            for role, mode in ROLE_MODES.items():
                body, call = modes[mode]
                (prefix_dir / (role + '.bin')).write_bytes(body)
                prefixes[role] = {**admission.pin(body), 'mode': mode, 'call': call, 'image': ROLE_PROGRAMS[role], 'packer': 'retained_request_stdio_packer'}
            (prefix_dir / 'hia-worker-admit.bin').write_bytes(prefix)
            prefixes['hia-worker-admit'] = {**admission.pin(prefix), 'magic': 'HIAWRF01', 'call': hole, 'image': 'worker_request', 'packer': 'worker_request_filter_packer'}
            template_asts = {'stdio': stdio_asts, 'worker_filter': filter_asts}
            loaded = {name: admission.pin(selected[name]) for name in sorted(set(guard.module_paths.values()))}
            opened = sorted(guard.opened_inputs)
        finally:
            guard.active = False
            sys.meta_path.remove(guard)
        for name, data in selected.items():
            require(admission.read_regular(materialized / name) == data, 'captured request author changed')
    for name, pin in manifest['current_files'].items():
        require(admission.capture(core_root, name, pin) == current[name], 'current request source changed')
    for name, pin in manifest['historical_files'].items():
        require(admission.capture(RETAINED / 'historical', name, pin) == retained[name], 'retained request source changed')
    require(current_profile.capture_core(core_root, baseline) == before and admission.read_regular(HERE / 'CURRENT_REQUEST_SOURCE_PINS.json') == manifest_raw and (admission.read_regular(HERE / 'current_request_author.py') == driver), 'request source author or complete current Core changed')
    checked_manifest, checked_raw = current_profile.load_manifest()
    require(checked_manifest == baseline and admission.pin(checked_raw) == manifest['current_core_manifest'], 'complete current source manifest changed')
    report = {'schema': 'hepta.hia.current-native-read-request-author-replay.v2', 'status': 'DECLARED_NATIVE_REQUEST_SOURCES_REPRODUCED', 'profile': PROFILE, 'core': manifest['core'], 'source_manifest': admission.pin(manifest_raw), 'driver': admission.pin(driver), 'complete_core_source_files': len(before), 'complete_core_snapshot': admission.pin(canonical(before)), 'current_source_inputs': {name: admission.pin(raw) for name, raw in current.items()}, 'retained_source_inputs': {name: admission.pin(raw) for name, raw in retained.items()}, 'current_mcp_author_source_count': 222, 'current_public_tool_count': 12, 'catalog': admission.pin(current[current_author.CATALOG]), 'request_adaptation': adaptation, 'schema_source_relation': {'catalog': current_profile.CATALOG, 'source_fixtures': source_fixtures, 'all_current_callers': 12, 'fixture_relabelled': False, 'native_relationship_qualified': False}, 'programs': programs, 'role_programs': ROLE_PROGRAMS, 'role_modes': ROLE_MODES, 'role_prefixes': prefixes, 'original_template_asts': template_asts, 'loaded_author_sources': loaded, 'opened_author_inputs': opened, 'native_target_entries': 0, 'elapsed_seconds': time.monotonic() - started, **{key: False for key in FALSE_BOUNDARIES}}
    require(len(json.loads(current[current_author.CATALOG])['tools']) == 12, 'current public catalog count differs')
    (output / 'REPORT.json').write_bytes(canonical(report))
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-source-root', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    report = qualify(args.core_source_root, args.output)
    print(json.dumps({'status': report['status'], 'programs': len(report['programs']), 'roles': len(report['role_programs']), 'native_target_entries': 0}, sort_keys=True))
if __name__ == '__main__':
    main()
