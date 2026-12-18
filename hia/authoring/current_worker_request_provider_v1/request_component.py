#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read the complete current-cold request owner and its five-helper selection.

This reader never executes an image or grants an installed-service qualification.
The supplied Capture retains the original bytes and physical file identity for
the full preparation or ordinary-consumer lifetime. Request decisions remain in
the original worker_request.hepta image and its existing foreign-value bridge.
"""
from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path

SOURCE = 'examples/hia_bootstrap/worker_request.hepta'
SELECTOR = 'HEPTA_HIA_WORKER_REQUEST_MANIFEST'
SCHEMA = 'hepta.hia.worker-request-native.v1'
IDENTITY_SOURCE = 'examples/hia_bootstrap/agent_identity.hepta'
REQUEST_COMPONENT = (SOURCE, SCHEMA, 'hepta.hia.worker-request-build.v1', SELECTOR, True)
IDENTITY_COMPONENT = (IDENTITY_SOURCE, 'hepta.hia.agent-identity-native.v1',
    'hepta.hia.agent-identity-build.v1', 'HEPTA_HIA_AGENT_IDENTITY_MANIFEST', False)
SELECTORS = (
    'HEPTA_HIA_AGENT_IDENTITY_MANIFEST',
    'HEPTA_HIA_AGENT_JOURNAL_MANIFEST',
    'HEPTA_HIA_SLOT_LEDGER_MANIFEST',
    'HEPTA_HIA_SLOT_RESULT_MANIFEST',
    SELECTOR,
)


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}


def document(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, 'duplicate original document key')
            result[key] = value
        return result
    def constant(_value):
        raise ValueError('nonfinite original document value')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def _inspect(capture, root, component, *, compiler_sha256, cold_report_sha256,
             cold_profile, source_manifest, source_input):
    """Retain all three physical files before interpreting a build receipt."""
    source_name, schema, build_schema, selector, profile_required = component
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root,
            'canonical private request component required')
    require(type(source_input) is dict and set(source_input) == {'bytes', 'sha256'}
            and type(source_input['bytes']) is int and source_input['bytes'] > 0
            and source_input['sha256'] == source_manifest[source_name],
            'complete current request source identity required')
    manifest_path = root / 'manifest.json'
    manifest_raw = capture.take(manifest_path)
    require(0 < len(manifest_raw) <= 16384, 'bounded request manifest required')
    manifest = document(manifest_raw)
    require(type(manifest) is dict and set(manifest) == {
                'schema', 'source_sha256', 'image_path', 'image_sha256', 'compiler_sha256'}
            and manifest['schema'] == schema
            and manifest['source_sha256'] == source_input['sha256']
            and manifest['compiler_sha256'] == compiler_sha256
            and type(manifest['image_path']) is str
            and Path(manifest['image_path']).name == manifest['image_path']
            and manifest['image_path'] not in {'', '.', '..'},
            'request manifest changed its source, compiler or image leaf')
    image_path = root / manifest['image_path']
    image_raw = capture.take(image_path)
    build_path = root / 'build.json'
    build_raw = capture.take(build_path)
    require(bool(image_raw) and pin(image_raw)['sha256'] == manifest['image_sha256'],
            'request image differs from its captured manifest')
    build = document(build_raw)
    require(type(build) is dict and build.get('schema') == build_schema
            and build.get('status') == 'NATIVE_CANDIDATE_BUILT'
            and build.get('manifest') == manifest
            and (build.get('profile') == cold_profile if profile_required else
                 build.get('agent_scalar_identity_application_built') is True
                 and build.get('whole_agent_protocol_and_persistence_replaced') is False)
            and build.get('source_manifest') == source_manifest
            and build.get('cold_report_sha256') == cold_report_sha256
            and build.get('production_activated') is False
            and build.get('all_input_equivalence_proved') is False
            and build.get('whole_stack_rewritten_in_hia') is False
            and type(build.get('native_compile_receipt')) is dict,
            'request component is not an original matching-source cold build')
    receipt = build['native_compile_receipt']
    require(receipt.get('status') == 'returned'
            and type(receipt.get('abi_status')) is int and receipt['abi_status'] == 0
            and type(receipt.get('core_u32')) is int and receipt['core_u32'] == len(image_raw)
            and receipt.get('source_unchanged') is True
            and receipt.get('forbidden_compiler_modules_loaded') == []
            and receipt.get('input_sha256') == source_input['sha256']
            and type(receipt.get('input_bytes')) is int
            and receipt['input_bytes'] == source_input['bytes']
            and receipt.get('artifact_sha256') == compiler_sha256
            and receipt.get('format') == 'flat-x86-64'
            and receipt.get('produced_image') == str(image_path)
            and type(receipt.get('produced_bytes')) is int
            and receipt['produced_bytes'] == len(image_raw)
            and receipt.get('produced_sha256') == manifest['image_sha256'],
            'request compile receipt changed the original source or output')
    result = {
        'identity': {'schema': schema, 'selector': selector,
            'manifest_path': str(manifest_path), 'manifest_sha256': pin(manifest_raw)['sha256'],
            'source_sha256': source_input['sha256'], 'image_path': str(image_path),
            'image_sha256': manifest['image_sha256'], 'compiler_sha256': compiler_sha256},
        'files': {label: {'path': str(path), **pin(raw)} for label, path, raw in (
            ('manifest', manifest_path, manifest_raw), ('image', image_path, image_raw),
            ('build', build_path, build_raw))},
    }
    capture.recheck()
    return result


def inspect(capture, root, **selection):
    return _inspect(capture, root, REQUEST_COMPONENT, **selection)


def inspect_identity(capture, root, **selection):
    return _inspect(capture, root, IDENTITY_COMPONENT, **selection)


def inspect_bundle(capture, path, *, identity, slot_identities, request):
    """Admit one fixed identity/request/three-slot selection without ambient input."""
    raw = capture.take(Path(path))
    value = document(raw)
    require(type(value) is dict and set(value) == {'schema', 'target', 'abi', 'helpers'}
            and value['schema'] == 'hepta.hia.native-helpers.v1'
            and value['target'] == 'linux-x86_64-lp64'
            and value['abi'] == 'hia-byte-six-argument-v1'
            and type(value['helpers']) is list and len(value['helpers']) == 5,
            'complete five-helper ordinary bundle required')
    expected = [(SELECTORS[0], identity['identity']['manifest_path'])] + [
        (SELECTORS[index], slot_identities[role]['manifest_path'])
        for index, role in enumerate(('journal', 'slot_ledger', 'slot_result'), 1)] + [
        (SELECTOR, request['identity']['manifest_path'])]
    for row, (selector, manifest_path) in zip(value['helpers'], expected, strict=True):
        require(type(row) is dict and set(row) == {'selector', 'manifest_path', 'manifest_sha256'}
                and row['selector'] == selector and row['manifest_path'] == manifest_path,
                'ordinary bundle changed a fixed helper selection')
        captured = capture.take(Path(manifest_path))
        require(pin(captured)['sha256'] == row['manifest_sha256'],
                'ordinary bundle changed a captured helper manifest')
        if selector == SELECTOR:
            require(row['manifest_sha256'] == request['identity']['manifest_sha256'],
                    'ordinary bundle request owner differs from the cold component')
    capture.recheck()
    return {'bundle': pin(raw), 'selectors': list(SELECTORS), 'helper_count': 5}
