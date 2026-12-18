#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Captured-data admission for current-cold Worker control/report and wire.

This reader never maps or executes an image. It binds the five original helper
images and both report companions without relabelling the remaining host IO.
"""
from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path

SOURCES = {'policy': 'examples/hia_bootstrap/worker_report.hepta',
           'wire': 'examples/hia_bootstrap/json_wire.hepta'}
SCHEMAS = {'policy': 'hepta.hia.worker-report-native.v1',
           'wire': 'hepta.hia.json-wire-native.v1'}
BUNDLE_SCHEMA = 'hepta.hia.worker-report-bundle.v1'
WORKER_SCHEMA = 'hepta.hia.native-helpers.v2'


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}


def document(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, 'duplicate report custody key')
            result[key] = value
        return result
    def constant(_value):
        raise ValueError('nonfinite report custody value')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def inspect(capture, root, *, compiler_sha256, cold_report_sha256,
            source_manifest, source_inputs):
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root,
            'canonical original report directory required')
    require(type(source_inputs) is dict and set(source_inputs) == set(SOURCES),
            'exact policy and wire input domain required')
    for name, source in SOURCES.items():
        item = source_inputs[name]
        require(type(item) is dict and set(item) == {'bytes', 'sha256'}
                and type(item['bytes']) is int and item['bytes'] > 0
                and item['sha256'] == source_manifest[source],
                'report source differs from the complete cold source domain')
    bundle_path, build_path = root / 'manifest.json', root / 'build.json'
    bundle_raw, build_raw = capture.take(bundle_path), capture.take(build_path)
    require(0 < len(bundle_raw) <= 8192, 'bounded report bundle required')
    bundle, build = document(bundle_raw), document(build_raw)
    require(type(bundle) is dict and set(bundle) == {
                'schema', 'policy_manifest', 'policy_manifest_sha256',
                'wire_manifest', 'wire_manifest_sha256'}
            and bundle['schema'] == BUNDLE_SCHEMA,
            'original report bundle contract required')
    require(type(build) is dict and set(build) == {
                'schema', 'scope', 'source_manifest', 'compiler_sha256',
                'cold_report_sha256', 'children', 'bundle', 'production_activated',
                'request_admission_independently_selected',
                'unselected_request_admission_is_hosted',
                'service_journal_installation_IO_and_runtime_process_owner_remain_foreign',
                'whole_worker_native'}
            and build['schema'] == 'hepta.hia.worker-report-build.v1'
            and build['scope'] == 'MATCHING_SOURCE_COLD_BUILD'
            and build['source_manifest'] == source_manifest
            and build['compiler_sha256'] == compiler_sha256
            and build['cold_report_sha256'] == cold_report_sha256
            and build['bundle'] == bundle
            and build['production_activated'] is False
            and build['request_admission_independently_selected'] is True
            and build['unselected_request_admission_is_hosted'] is True
            and build['service_journal_installation_IO_and_runtime_process_owner_remain_foreign'] is True
            and build['whole_worker_native'] is False
            and type(build['children']) is dict and set(build['children']) == set(SOURCES),
            'complete original matching-source report construction required')
    files = {'bundle': {'path': str(bundle_path), **pin(bundle_raw)},
             'build': {'path': str(build_path), **pin(build_raw)}}
    children = {}
    for name in SOURCES:
        require(bundle[name + '_manifest'] == name + '/manifest.json',
                'report companion must use its original fixed child path')
        manifest_path = root / name / 'manifest.json'
        manifest_raw = capture.take(manifest_path)
        require(0 < len(manifest_raw) <= 16384
                and pin(manifest_raw)['sha256'] == bundle[name + '_manifest_sha256'],
                'report companion manifest identity differs')
        manifest = document(manifest_raw)
        require(type(manifest) is dict and set(manifest) == {
                    'schema', 'source_sha256', 'image_path', 'image_sha256', 'compiler_sha256'}
                and manifest['schema'] == SCHEMAS[name]
                and manifest['source_sha256'] == source_inputs[name]['sha256']
                and manifest['compiler_sha256'] == compiler_sha256
                and type(manifest['image_path']) is str
                and Path(manifest['image_path']).name == manifest['image_path']
                and manifest['image_path'] not in {'', '.', '..'},
                'report companion source, compiler or image leaf differs')
        image_path = manifest_path.parent / manifest['image_path']
        image_raw = capture.take(image_path)
        require(bool(image_raw) and pin(image_raw)['sha256'] == manifest['image_sha256'],
                'report companion executable differs')
        child = build['children'][name]
        require(type(child) is dict and set(child) == {'manifest', 'native_compile_receipt'}
                and child['manifest'] == manifest and type(child['native_compile_receipt']) is dict,
                'complete report companion construction receipt required')
        receipt = child['native_compile_receipt']
        require(receipt.get('status') == 'returned'
                and type(receipt.get('abi_status')) is int and receipt['abi_status'] == 0
                and type(receipt.get('core_u32')) is int and receipt['core_u32'] == len(image_raw)
                and receipt.get('source_unchanged') is True
                and receipt.get('forbidden_compiler_modules_loaded') == []
                and receipt.get('input_sha256') == source_inputs[name]['sha256']
                and type(receipt.get('input_bytes')) is int
                and receipt['input_bytes'] == source_inputs[name]['bytes']
                and receipt.get('artifact_sha256') == compiler_sha256
                and receipt.get('format') == 'flat-x86-64'
                and receipt.get('produced_image') == str(image_path)
                and type(receipt.get('produced_bytes')) is int
                and receipt['produced_bytes'] == len(image_raw)
                and receipt.get('produced_sha256') == manifest['image_sha256'],
                'original report compile source, budget outcome or output differs')
        files[name + '_manifest'] = {'path': str(manifest_path), **pin(manifest_raw)}
        files[name + '_image'] = {'path': str(image_path), **pin(image_raw)}
        children[name] = {'manifest': manifest, 'native_compile_receipt': receipt}
    result = {'bundle': {'path': str(bundle_path), **pin(bundle_raw)},
              'files': files, 'children': children, 'source_inputs': source_inputs,
              'native_images': 2, 'whole_worker_native': False}
    capture.recheck()
    return result


def inspect_worker_bundle(capture, path, *, helpers, report):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            'canonical original v2 Worker selection required')
    raw = capture.take(path)
    require(0 < len(raw) <= 16384, 'bounded original Worker selection required')
    value = document(raw)
    require(type(value) is dict and set(value) == {
                'schema', 'target', 'abi', 'helpers_bundle', 'helpers_bundle_sha256',
                'report_bundle', 'report_bundle_sha256'}
            and value['schema'] == WORKER_SCHEMA
            and value['target'] == 'linux-x86_64-lp64'
            and value['abi'] == 'hia-byte-six-argument-v1'
            and value['helpers_bundle'] == helpers['bundle']['path']
            and value['helpers_bundle_sha256'] == helpers['bundle']['sha256']
            and value['report_bundle'] == report['bundle']['path']
            and value['report_bundle_sha256'] == report['bundle']['sha256'],
            'v2 Worker selection changed a transitive original owner')
    for source, expected in ((helpers['bundle']['path'], helpers['bundle']),
                             (report['bundle']['path'], report['bundle'])):
        actual = capture.take(Path(source))
        require(pin(actual) == {name: expected[name] for name in ('bytes', 'sha256')},
                'v2 transitive bundle changed after its original admission')
    capture.recheck()
    return {'bundle': {'path': str(path), **pin(raw)}, 'value': value,
            'base_helper_count': 5, 'report_companions': 2, 'native_images': 7}
