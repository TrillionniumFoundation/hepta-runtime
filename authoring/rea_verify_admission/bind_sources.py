#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind the public271 successor without changing either original source authority.

The fixed complete c72 binding supplies the unchanged metadata. This author
reads every current source and mode independently, admits the exact new graph,
and applies the explicit REA layout extension. The current output binding is
never an input to generation. Executing this author is source qualification
only; it does not transfer any historical native or business result.
"""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SELF = 'authoring/rea_verify_admission/bind_sources.py'
CATALOG = 'authoring/public_filebytes_combined_v1/SOURCE_PATHS.json'
BASELINE = 'authoring/rea_verify/original_runtime_mcp_sources.json'
BASELINE_PIN = dict(bytes=502241, sha256='1daab7bb0ca01b63bf1883a7c16fa31732395cf16c4a7f6a861c706f0b6a2477')
BASELINE_PARENT = 'c72f73873fcd82c44f9240b3dae2edc6fe4cbcae'
INTEGRATION = 'authoring/rea_verify/integration.json'
ORIGINAL_BINDER = 'authoring/public_filebytes_combined_v1/bind_sources.py'
ORIGINAL_BINDER_PIN = dict(bytes=5419, sha256='b729b20d24478626022d6accaf63e4c61e14c08f2d9ed703faa26509ecbe8477')
CURRENT_SOURCE_COUNT = 1865
REGISTERED = [
    'batch_edit', 'binary_patch_inode', 'binary_read', 'binary_upload',
    'binary_write', 'directory_create', 'directory_move', 'effective_config',
    'execution_shadow_admit', 'extract_lines', 'file_info', 'file_move',
    'host_health', 'host_list', 'read_multiple_files', 'rea_static_profiles',
    'rea_verify_evidence', 'text_editor', 'text_file_write', 'view',
    'weight_bellman_plan', 'weight_profiles', 'workdir',
]
REA_MEMBERS = [
    ('rea_verify_params', 'public_rea_verify_params', 'history.v1'),
    ('rea_verify_gateway', 'public_rea_verify_gateway', 'history.v1'),
    ('rea_verify_roots', 'public_rea_verify_roots', 'history.v1'),
]
REA_PRODUCTS = ['flow', 'error', 'engine_packer', 'params', 'roots', 'gateway', 'frontend']
REA_TABLE = ['owner', 'descriptor', 'flow', 'verify', 'canonical', 'sha', 'js',
             'number', 'finish', 'unique', 'span_number', 'error', 'file']


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def unique(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            require(key not in result, 'duplicate source authority member: ' + key)
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def one_literal(document, name):
    values = []
    for node in ast.walk(document):
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if isinstance(key, ast.Constant) and key.value == name:
                    values.append(ast.literal_eval(value))
    require(len(values) == 1, 'one complete public registration literal required: ' + name)
    return values[0]


def generate(source):
    root = Path(source).resolve(strict=True)
    sys.path.insert(0, str(root / 'scripts'))
    from public_filebytes_build import profiles, read_source, source_paths
    from public_nine_build import (
        MEMBERS, EXTRA, FENCE, BASE, TRANSPORT, BOUNDARIES, FIXTURE_BOUNDARIES,
        HELPERS, GENERIC_SSH_SOURCES, GENERIC_SSH_EXTENSION, catalog_source_paths,
    )
    from public_rea_verify_build import NATIVE, TABLE, source_paths as rea_source_paths

    baseline_raw, baseline_mode = read_source(root, BASELINE)
    require(pin(baseline_raw) == BASELINE_PIN and baseline_mode == '100644',
            'complete original c72 source authority differs')
    binding = unique(baseline_raw)
    require(binding['schema'] == 'hepta.runtime.public-source-closure.v2'
            and len(binding['sources']) == 1742,
            'complete original c72 source domain differs')
    original_raw, original_mode = read_source(root, ORIGINAL_BINDER)
    require(pin(original_raw) == ORIGINAL_BINDER_PIN and original_mode == '100644',
            'original combined259 binding author differs')
    domain_profiles = profiles(root)
    original_domains = {
        name: {key: value for key, value in profile.items() if key != 'files'}
        for name, profile in domain_profiles['domains'].items()
    }
    require(binding['original_complete_domains'] == original_domains
            and original_domains['current']['source_count'] == 1539
            and original_domains['filebytes']['source_count'] == 615,
            'complete original independent source authorities differ')
    old_layout = binding['current_layout']
    require([old_layout[key] for key in (
        'descriptor_slots', 'direct_hia_members', 'expected_physical_containers',
        'expected_runtime_hia_images', 'source_registered_route_count',
        'source_unregistered_route_count', 'complete_catalog_declaration_input_count',
        'work_high', 'output_high')] == [105, 154, 158, 259, 22, 114, 136, 14912, 14920],
        'fixed original combined259 layout differs')

    catalog_raw, catalog_mode = read_source(root, CATALOG)
    catalog = unique(catalog_raw)
    require(catalog.get('schema') == 'hepta.runtime.combined-source-paths.v1'
            and catalog_mode == '100644', 'current source catalog differs')
    names = catalog['paths']
    require(type(names) is list and all(type(name) is str for name in names)
            and names == sorted(set(names)) and len(names) == CURRENT_SOURCE_COUNT
            and {SELF, CATALOG, BASELINE, ORIGINAL_BINDER, INTEGRATION} <= set(names)
            and 'native/runtime_mcp_sources.json' not in names,
            'current source catalog is not the exact acyclic domain')
    require(set(binding['sources']) <= set(names), 'an original c72 input disappeared')
    required = {
        BASE, TRANSPORT, *BOUNDARIES, *FIXTURE_BOUNDARIES, *HELPERS,
        *GENERIC_SSH_SOURCES, GENERIC_SSH_EXTENSION,
        *source_paths(root), *catalog_source_paths(root), *rea_source_paths(root),
        'native/runtime_mcp_image_packer.hepta',
        *('native/' + name + '.hepta' for _, name, _ in MEMBERS),
    }
    require(required <= set(names), 'current source catalog omits an actual build input')
    require(len(MEMBERS) == 157 and len(EXTRA) == 109
            and [row[0] for row in MEMBERS[-5:]] == FENCE
            and MEMBERS[-8:-5] == REA_MEMBERS
            and len({row[0] for row in MEMBERS}) == len(MEMBERS)
            and ('mcp', 'public_rea_verify_frontend', 'history.v1') in MEMBERS
            and EXTRA[105:] == ['rea_verify_params', 'rea_verify_gateway', 'rea_verify_roots', None]
            and NATIVE == REA_PRODUCTS and TABLE == REA_TABLE,
            'exact public271 graph, fence placement or native REA table differs')
    registration_raw, unused_mode = read_source(root, 'scripts/public_nine_build.py')
    registration = ast.parse(registration_raw, filename='scripts/public_nine_build.py')
    require(one_literal(registration, 'source_registered_tools') == REGISTERED
            and one_literal(registration, 'implemented_tools') == REGISTERED
            and one_literal(registration, 'source_registered_route_count') == 23
            and one_literal(registration, 'source_unregistered_route_count') == 113,
            'complete actual public source registration differs')

    integration_raw, integration_mode = read_source(root, INTEGRATION)
    integration = unique(integration_raw)
    require(integration['parent'] == BASELINE_PARENT
            and integration['original_binding'] == BASELINE_PIN
            and integration_mode == '100644',
            'complete source-author transition differs')
    sources, modes = {}, {}
    for name in names:
        raw, mode = read_source(root, name)
        sources[name], modes[name] = pin(raw), mode
    binding['sources'] = sources
    layout = copy.deepcopy(old_layout)
    layout.update(
        descriptor_slots=109, direct_hia_members=157,
        expected_physical_containers=172, expected_runtime_hia_images=271,
        implemented_route_count=23, source_registered_route_count=23,
        source_unregistered_route_count=113, work_high=16128, output_high=16136,
        rea_verify_additional_hia_members=9, rea_verify_cooperative_offset=15168,
        rea_verify_frontend_local_child=24, rea_verify_pending_node_offsets=[3888, 3896],
        rea_verify_public_selector=23, rea_verify_slots=[105, 106, 107, 108],
        rea_verify_worker_count_offset=15192, rea_verify_worker_list_offset=15184,
        rea_verify_worker_wake_offset=15176,
    )
    binding['current_layout'] = layout
    composition = binding['configured_filebytes_composition']
    composition['source_catalog'] = dict(path=CATALOG, **pin(catalog_raw))
    composition['source_modes'] = modes
    binding['public_rea_verify_extension'] = dict(
        schema='hepta.runtime.public-rea-verify.source-extension.v1',
        public_tool='rea_verify_evidence', source_author_parent=BASELINE_PARENT,
        integration_parent='8b426d707634d76d622cb63f4c6ac319da6fcf0b',
        source_integration=dict(path=INTEGRATION, **pin(integration_raw)),
        new_hia_products=['public_rea_verify_' + name for name in REA_PRODUCTS],
        original_function_sources=['src/mcp/rea_evidence.rs', 'src/mcp/rea_evidence_stream.rs',
                                   'src/mcp/rea_evidence_creation.rs', 'src/mcp/rea_files.rs'],
        typed_parameter_slot=105, gateway_slot=106, roots_slot=107, read_only_body_slot=108,
        query_slot=11, query=16, public_selector=23, frontend_local_child=24,
        private_owner_context_bytes=303104, private_owner_pending_offsets=[312, 320, 328],
        actual_io_worker_stack_bytes=65536,
        retains_original_notification_and_future_drop_distinction=True,
        outstanding_blocking_io_retained_until_joined=True, no_cooperative_yield_after_io=True,
        current_fresh_build_qualified=False, current_public_routes_qualified=False,
        old_path_removed=False, whole_runtime_replaced=False,
    )
    require(binding['qualification'] == dict(
        all_previous_nested_flags_are_historical_only=True,
        historical_results_do_not_qualify_this_composed_graph=True,
        combined_native_build='NOT_RUN', combined_public_routes='NOT_RUN',
        generic_ssh_lifecycle='NOT_RUN', fresh_cold='NOT_RUN',
        **{'async': False, 'full_sdk': False, 'whole_runtime': False}),
        'historical source qualification flags differ')
    for name, expected in sources.items():
        raw, mode = read_source(root, name)
        require(pin(raw) == expected and mode == modes[name],
                'source bytes or mode changed during binding: ' + name)
    require(read_source(root, CATALOG)[0] == catalog_raw
            and read_source(root, BASELINE)[0] == baseline_raw
            and read_source(root, INTEGRATION)[0] == integration_raw,
            'source authority changed during binding')
    return binding


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=ROOT)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    binding = generate(args.source)
    out = args.output.absolute()
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open('xb') as stream:
        stream.write(encoded(binding))
    print(json.dumps(dict(
        schema=binding['schema'], source_count=len(binding['sources']),
        binding=pin(out.read_bytes()), native_executed=False,
        registered_routes=23, catalog_declarations=136,
    )))


if __name__ == '__main__':
    main()
