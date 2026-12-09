#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read a real cold campaign, then reject isolated mutations of its exact inputs.

The original source, toolchain, bootstrap and cold directory are read-only.
This command executes the original native final admission executable, not the
cold campaign. It cannot qualify a Worker or a different source revision.
"""
from __future__ import annotations

import argparse
import copy
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'deploy'))
import hia_native_cold_v2 as current


def save(path, value):
    raw = json.dumps(value, sort_keys=True, indent=2).encode() + b'\n'
    with path.open('xb') as stream:
        stream.write(raw)
    return current.pin(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'cold', 'toolchain', 'bootstrap', 'source-profile', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('source-profile', 'toolchain-manifest', 'cold-report'):
        parser.add_argument('--expected-' + name + '-sha256', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    output = args.output.absolute()
    output.mkdir(mode=0o700)
    inputs = (args.source, args.cold, args.toolchain, args.bootstrap)
    current.require(not any(output.is_relative_to(path.absolute()) for path in inputs),
                    'negative fixtures must be outside every original evidence tree')
    started = time.monotonic_ns()
    captured = current.Capture()
    profile_raw = captured.read(args.source_profile)
    current.require(sha256(profile_raw).hexdigest() == args.expected_source_profile_sha256,
                    'source profile administrator pin differs')
    profile = current.checked_profile(current.read_json(profile_raw))
    kwargs = dict(expected_toolchain_manifest_sha256=args.expected_toolchain_manifest_sha256,
                  expected_cold_report_sha256=args.expected_cold_report_sha256)
    report = {'schema': 'hepta.runtime.native-cold-controls.v1', 'status': 'STARTED',
              'source_commit': profile['commit'], 'source_profile_file': current.pin(profile_raw),
              'scope': 'REAL_NATIVE_FINAL_GATE_AND_PHYSICAL_COLD_INPUT_CONTROLS',
              'native_cold_execution_repeated': False, 'whole_worker_native_qualified': False,
              'whole_native_delivery_qualified': False, 'production_activated': False,
              'controls': []}
    save(output / 'started.json', report)
    positive = current.admit(*inputs, profile, **kwargs)
    positive['source_profile_file'] = current.pin(profile_raw)
    report['complete_positive_admission'] = save(output / 'positive.json', positive)

    cold_raw = captured.read(args.cold / 'final-cold.json')
    contract_raw = captured.read(args.source / current.CONTRACT)
    contract = current.read_json(contract_raw)
    sources = {**contract['source_identity']['files'], current.CONTRACT: sha256(contract_raw).hexdigest()}
    image = captured.read(args.toolchain / 'hia-cold-report-admit')
    compiler = captured.read(args.cold / 'qualification/base/B3.flat')
    native_report = current.read_json(cold_raw)
    report['native_gate_image'] = current.pin(image)

    def refused(name, operation, message=None, native=False):
        before = time.monotonic_ns()
        try:
            operation()
        except (ValueError, OSError) as error:
            if native:
                current.require(isinstance(error, current.NativeAdmissionRefusal),
                                name + ': native gate did not produce a terminal refusal')
                # source_release_cold_admit.entry returns 16 when admit returns
                # zero. This is the original source-build protocol, not the
                # generic filter's different exit-2 refusal convention.
                save(output / ('observed-' + name + '.json'), error.evidence)
                current.require(error.evidence['returncode'] == 16
                                and error.evidence['stdout_hex'] == error.evidence['stderr_hex'] == '',
                                name + ': native gate failed outside its declared input refusal')
            if message is not None:
                current.require(message in str(error), name + ': rejected for a different reason: ' + str(error))
            row = {'name': name, 'refused': True, 'error_type': type(error).__name__,
                   'error': str(error), 'wall_elapsed_ns': time.monotonic_ns() - before}
            if native:
                row['native_process'] = error.evidence
            report['controls'].append(row)
            save(output / (str(len(report['controls'])).zfill(3) + '-' + name + '.json'), row)
        else:
            raise AssertionError(name + ': modified input was accepted')

    def native_variant(name, change):
        value = copy.deepcopy(native_report)
        change(value)
        raw = current.encoded(value)
        refused(name, lambda: current.native_admit(image, raw, contract_raw, sources, compiler), native=True)

    for field, value in (('returncode', False), ('qualification_wall_limit_seconds', 181),
                         ('cleanup_wall_limit_seconds', 4), ('nested_wall_elapsed_ns', 180_000_000_001),
                         ('cleanup_wall_elapsed_ns', 3_000_000_001)):
        native_variant('native-' + field, lambda row, field=field, value=value: row.__setitem__(field, value))
    for name in native_report['checks']:
        native_variant('native-check-' + name,
                       lambda row, name=name: row['checks'].__setitem__(name, 1))
    native_variant('native-missing-phase', lambda row: row['phases'].pop())
    native_variant('native-duplicate-phase', lambda row: row['phases'].__setitem__(-1, row['phases'][0]))
    native_variant('native-incomplete-phase', lambda row: row['phases'][0].__setitem__('sealed', False))
    native_variant('native-phase-bool-exit', lambda row: row['phases'][0].__setitem__('returncode', False))
    native_variant('native-foreign-source', lambda row: row['source_manifest'].__setitem__(current.CONTRACT, '0' * 64))
    native_variant('native-foreign-profile', lambda row: row.__setitem__('profile', 'other-profile'))
    native_variant('native-not-a-fixed-point', lambda row: row['generation_sha256'].__setitem__(2, '0' * 64))
    native_variant('native-no-modified-discrimination',
                   lambda row: row.__setitem__('modified_generation_sha256', ['a' * 64] * 3))
    refused('native-actual-compiler-byte', lambda: current.native_admit(image, cold_raw, contract_raw,
            sources, bytes([compiler[0] ^ 1]) + compiler[1:]), native=True)

    for field, value in (('expected_toolchain_manifest_sha256', '0' * 64),
                         ('expected_cold_report_sha256', '0' * 64)):
        selected = {**kwargs, field: value}
        refused('original-' + field, lambda selected=selected: current.admit(*inputs, profile, **selected),
                'identity differs')

    def fixture(path, raw):
        target = output / 'fixtures' / path
        target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with target.open('xb') as stream:
            stream.write(raw)
        return target

    source_copy = output / 'fixtures/source'
    for name in (current.CONTRACT, current.AUTHORITY, current.CATALOG):
        fixture('source/' + name, captured.read(args.source / name))
    refused('missing-source', lambda: current.admit(source_copy, *inputs[1:], profile, **kwargs))
    changed = source_copy / current.CATALOG
    raw = changed.read_bytes()
    changed.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
    refused('foreign-catalog-byte', lambda: current.admit(source_copy, *inputs[1:], profile, **kwargs),
            'selected source identity differs: ' + current.CATALOG)

    tool_raw = captured.read(args.toolchain / 'toolchain.manifest.hiasxm')
    source_raw = captured.read(args.toolchain / 'source.manifest.hiasxm')
    tools = current.manifest(tool_raw)
    tool_copy = output / 'fixtures/toolchain'
    fixture('toolchain/toolchain.manifest.hiasxm', tool_raw)
    fixture('toolchain/source.manifest.hiasxm', source_raw)
    refused('missing-loaded-root', lambda: current.admit(args.source, args.cold, tool_copy,
            args.bootstrap, profile, **kwargs))
    first = next(iter(tools))
    raw = captured.read(args.toolchain / first)
    fixture('toolchain/' + first, bytes([raw[0] ^ 1]) + raw[1:])
    refused('foreign-loaded-root-byte', lambda: current.admit(args.source, args.cold, tool_copy,
            args.bootstrap, profile, **kwargs), 'actual toolchain/root bytes differ: ' + first)

    reader = current.fixed_reader('hia_native_cold_stream_reader.py', captured)
    smallest = min(positive['phases'], key=lambda item: item['archive']['bytes'])
    archive_raw = captured.read(args.cold / 'qualification' / (smallest['id'] + '.hiaqar'))
    for name, raw in (('archive-partial', archive_raw[:-1]), ('archive-extra', archive_raw + b'x'),
                      ('archive-member-byte', archive_raw[:-1] + bytes([archive_raw[-1] ^ 1]))):
        path = fixture(name + '.hiaqar', raw)
        def read_archive(path=path):
            with current.Capture().file(path) as held:
                return reader.archive_summary(held)
        refused(name, read_archive)

    owner_raw = captured.read(args.cold / 'process-owner.receipt')
    for word, value in ((6, 181), (7, 4_000_000_000), (22, 0)):
        raw = bytearray(owner_raw)
        struct.pack_into('<Q', raw, word * 8, value)
        refused('owner-word-' + str(word), lambda raw=bytes(raw): current.owner_receipt(raw))

    captured.unchanged()
    report.update(status='PASS', control_count=len(report['controls']),
                  native_refusal_count=sum('native_process' in row for row in report['controls']),
                  all_captured_original_inputs_unchanged=True,
                  elapsed_ns=time.monotonic_ns() - started)
    identity = save(output / 'report.json', report)
    print(json.dumps({'status': report['status'], 'controls': report['control_count'],
                      'native_refusals': report['native_refusal_count'], **identity}))


if __name__ == '__main__':
    main()
