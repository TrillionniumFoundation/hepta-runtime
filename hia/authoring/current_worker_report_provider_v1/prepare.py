#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build an explicit native request, control/report, wire and slot installation.

The original current-cold builders and the original 60-second slot preparation
run without rewritten budgets or native-entry bodies. This prepares an explicit
operator bundle; it neither changes an active Worker nor qualifies its business
effects. The ordinary consumer must independently admit this exact result.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import traceback
import types

RUNTIME = 'ffce39e100f3d6d1faae7868f36de835e13ecd9e'
RUNTIME_TREE = '83afe9c8e142b3e931080639ec8490ac9a89eab9'
ORIGINAL = 'hia/authoring/current_slot_result_provider_v1/qualify.py'
ORIGINAL_PIN = {'bytes': 25951, 'sha256': '87cb04a67de2604e15c96fe9e0f16a6bc5c78fafbc41915ac09f19c073bec600'}
COMPONENT_PIN = {'bytes': 8271, 'sha256': 'b05d8d879f02d9e324f7406f7620ee62ddf72c66e024a9d736732d394e94ffc4'}
REPORT_COMPONENT_PIN = {'bytes': 9130, 'sha256': '248b4d64964e5bf5fd4199adbb72430c3e34a40111ffa60ca9cd051da8308362'}


def captured_module(name, path, expected):
    """Execute only the retained verified raw buffer, without import caches."""
    path = Path(path)
    if path.resolve(strict=True) != path or name in sys.modules:
        raise ValueError('unique canonical captured source required')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    stamp = lambda value: tuple(getattr(value, key) for key in fields)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != expected['bytes']:
            raise ValueError('captured source is not the original regular file')
        pieces = []
        remaining = expected['bytes'] + 1
        while remaining:
            part = os.read(fd, min(remaining, 1 << 20))
            if not part:
                break
            pieces.append(part)
            remaining -= len(part)
        raw = b''.join(pieces)
        if ({'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()} != expected
                or stamp(info) != stamp(os.fstat(fd)) or stamp(info) != stamp(path.lstat())):
            raise ValueError('captured source bytes or identity changed')
    finally:
        os.close(fd)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    except BaseException:
        if sys.modules.get(name) is module:
            del sys.modules[name]
        raise
    return module, raw, stamp(info)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'cold', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('hepta-commit', 'hepta-tree', 'cold-sha256'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    os.umask(0o022)
    if not sys.flags.isolated or not sys.dont_write_bytecode or sys.flags.optimize:
        raise ValueError('unoptimized isolated captured preparation required')
    runtime, hepta = args.runtime.resolve(strict=True), args.hepta.resolve(strict=True)
    output = args.output.absolute()
    output.mkdir(mode=0o700)
    started = time.monotonic()
    report = {'schema': 'hepta.runtime.current-worker-control-report-construction.v1',
        'status': 'STARTED', 'runtime_commit': RUNTIME, 'runtime_tree': RUNTIME_TREE,
        'hepta_commit': args.hepta_commit, 'hepta_tree': args.hepta_tree,
        'selected_helpers': 7, 'base_helpers': 5, 'report_companions': 2,
        'slot_owners': 3, 'request_owner': True, 'identity_companion': True,
        'worker_control_report_and_wire_native': True,
        'whole_worker_native': False, 'worker_business_execution_qualified': False,
        'MCP_qualified': False, 'production_activated': False,
        'native_entry_counts_independently_measured': False}
    code = 1
    def save():
        report['elapsed_seconds'] = time.monotonic() - started
        (output / 'REPORT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    try:
        original_path = Path(__file__).resolve().parents[3] / ORIGINAL
        original, original_raw, original_stamp = captured_module(
            '_worker_request_original_slot_qualification', original_path, ORIGINAL_PIN)
        require, pin = original.require, original.pin
        capture = original.Capture()
        require(capture.take(original_path, ORIGINAL_PIN) == original_raw
                and capture.files[original_path][1] == original_stamp, 'original source custody changed')
        component_path = Path(__file__).resolve().parent.parent / 'current_worker_request_provider_v1' / 'request_component.py'
        component, component_raw, component_stamp = captured_module(
            '_worker_request_current_component', component_path, COMPONENT_PIN)
        require(capture.take(component_path, COMPONENT_PIN) == component_raw
                and capture.files[component_path][1] == component_stamp, 'component source custody changed')
        report_path = Path(__file__).resolve().parent / 'report_component.py'
        report_reader, report_raw, report_stamp = captured_module(
            '_worker_report_current_component', report_path, REPORT_COMPONENT_PIN)
        require(capture.take(report_path, REPORT_COMPONENT_PIN) == report_raw
                and capture.files[report_path][1] == report_stamp, 'report source custody changed')
        capture.take(Path(__file__).resolve())
        before = {'runtime': original.source_snapshot(runtime, RUNTIME, RUNTIME_TREE),
                  'hepta': original.source_snapshot(hepta, args.hepta_commit, args.hepta_tree)}
        (output / 'SOURCE_BEFORE.json').write_bytes(original.encode(before))
        helper_raw = capture.take(runtime / original.HELPER, original.HELPER_PIN)
        helper = original.load_captured('_worker_request_original_slot_helper', runtime / original.HELPER, helper_raw)
        imports = helper.prepare_source_imports([hepta, runtime], output / 'import-cache')
        sys.path.insert(0, str(hepta))
        cold_raw = capture.take(args.cold.resolve(strict=True))
        require(pin(cold_raw)['sha256'] == args.cold_sha256, 'selected original cold report differs')
        compiler, admitted_cold, binding = helper.admit_cold_compiler(hepta, args.cold)
        require(admitted_cold == cold_raw, 'cold admission changed captured report bytes')
        compiler_raw = capture.take(compiler)
        cold = component.document(cold_raw)
        environment = helper.clean_environment()
        environment['PYTHONDONTWRITEBYTECODE'] = '1'
        from tools.build_hia_agent_identity import build as build_identity
        from tools.build_hia_json_preflight import build as build_request
        from tools.build_hia_worker_report import build as build_report, bind_worker_bundle
        identity_manifest = build_identity(output / 'identity', compiler, args.cold)
        slot, preparation = helper.prepare_native_slot_status_components(
            hepta, output, compiler, args.cold, environment, native_result=True)
        request_source = capture.take(hepta / component.SOURCE)
        source_input = pin(request_source)
        require(source_input['sha256'] == cold['source_manifest'][component.SOURCE],
                'request source differs from the admitted current cold source map')
        request_manifest = build_request(output / 'worker-request', compiler, args.cold, candidate='worker-request')
        def inspect_request():
            return component.inspect(capture, request_manifest.parent,
                compiler_sha256=pin(compiler_raw)['sha256'], cold_report_sha256=pin(cold_raw)['sha256'],
                cold_profile=cold['profile'], source_manifest=cold['source_manifest'], source_input=source_input)
        identity_source = pin(capture.take(hepta / component.IDENTITY_SOURCE))
        def inspect_identity():
            return component.inspect_identity(capture, identity_manifest.parent,
                compiler_sha256=pin(compiler_raw)['sha256'], cold_report_sha256=pin(cold_raw)['sha256'],
                cold_profile=cold['profile'], source_manifest=cold['source_manifest'], source_input=identity_source)
        identity_component = inspect_identity()
        request_component = inspect_request()
        report_sources = {name: pin(capture.take(hepta / path))
                          for name, path in report_reader.SOURCES.items()}
        report_manifest = build_report(output / 'worker-report', compiler, args.cold)
        def inspect_report():
            return report_reader.inspect(capture, report_manifest.parent,
                compiler_sha256=pin(compiler_raw)['sha256'], cold_report_sha256=pin(cold_raw)['sha256'],
                source_manifest=cold['source_manifest'], source_inputs=report_sources)
        report_component = inspect_report()
        bundle = output / 'native-helpers.json'
        value = {'schema': 'hepta.hia.native-helpers.v1', 'target': 'linux-x86_64-lp64',
            'abi': 'hia-byte-six-argument-v1', 'helpers': [
                {'selector': component.SELECTORS[0], 'manifest_path': str(identity_manifest),
                 'manifest_sha256': helper.digest(identity_manifest)}] + [
                {'selector': item['selector'],
                 'manifest_path': preparation['identities'][item['role']]['manifest_path'],
                 'manifest_sha256': preparation['identities'][item['role']]['manifest_sha256']}
                for item in helper.native_slot_status_components(True)] + [
                {'selector': component.SELECTOR, 'manifest_path': str(request_manifest),
                 'manifest_sha256': request_component['identity']['manifest_sha256']}]}
        helper.write_json(bundle, value)
        base_selected = component.inspect_bundle(capture, bundle, identity=identity_component,
            slot_identities=preparation['identities'], request=request_component)
        worker_bundle, bundle_sha = bind_worker_bundle(output / 'worker-native-bundle.json',
                                                       bundle, report_manifest)
        selected = report_reader.inspect_worker_bundle(capture, worker_bundle,
                                                       helpers=base_selected, report=report_component)
        require(selected['bundle']['sha256'] == bundle_sha, 'original v2 bundle constructor pin differs')
        bundle = worker_bundle
        argv = [sys.executable, '-B', '-E', '-s', '-m', 'hepta.hia_agent_worker', '--installation-manifest',
                '--native-helpers-manifest', str(bundle), '--expected-native-helpers-sha256', bundle_sha]
        installed = subprocess.run(argv, cwd=hepta, env=environment, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=30)
        (output / 'installation.stdout.json').write_bytes(installed.stdout)
        (output / 'installation.stderr').write_bytes(installed.stderr)
        report['installation_process'] = {'argv': argv, 'returncode': installed.returncode,
            'stdout': pin(installed.stdout), 'stderr': pin(installed.stderr), 'timeout_seconds': 30}
        require(installed.returncode == 0 and installed.stderr == b'', 'ordinary installation-manifest process refused')
        installation = component.document(installed.stdout)
        require(type(installation) is dict and set(installation) == {
            'worker_sha256', 'backend_sha256', 'catalog_sha256', 'native_helpers_sha256'}
            and installation['native_helpers_sha256'] == bundle_sha
            and installation['catalog_sha256'] == helper.digest(hepta / 'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json')
            == helper.digest(runtime / 'src/mcp/hia_tool_catalog.json'), 'same-source ordinary installation required')
        observed = helper.inspect_native_slot_status_components(slot,
            compiler_sha256=preparation['compiler_sha256'], cold_report_sha256=preparation['cold_report_sha256'],
            cold_profile=preparation['cold_profile'], source_manifest=preparation['source_manifest'],
            source_inputs=preparation['source_inputs'], native_result=True)
        require(observed == {key: preparation[key] for key in ('identities', 'files')},
                'original three-slot preparation changed')
        for row in observed['files'].values():
            capture.take(Path(row['path']), {key: row[key] for key in ('bytes', 'sha256')})
        require(inspect_request() == request_component, 'request component changed before publication')
        require(inspect_identity() == identity_component, 'identity companion changed before publication')
        require(component.inspect_bundle(capture, output / 'native-helpers.json', identity=identity_component,
            slot_identities=preparation['identities'], request=request_component) == base_selected,
            'five-helper selection changed before publication')
        require(inspect_report() == report_component, 'report companions changed before publication')
        require(report_reader.inspect_worker_bundle(capture, bundle,
            helpers=base_selected, report=report_component) == selected,
            'v2 Worker selection changed before publication')
        require([helper.source_import_inventory(root) for root in (hepta, runtime)] == imports,
                'complete imported source bytes changed')
        require(original.source_snapshot(runtime, RUNTIME, RUNTIME_TREE) == before['runtime']
                and original.source_snapshot(hepta, args.hepta_commit, args.hepta_tree) == before['hepta'],
                'complete original source bytes or physical identity changed')
        capture.recheck()
        report.update(status='CONSTRUCTION_AND_INSTALLATION_MANIFEST_PASS', source_unchanged=True,
            installation=installation, cold_source_binding=binding, selected_bundle=selected,
            base_selected_bundle=base_selected, worker_report_component=report_component,
            worker_report_sources=report_sources,
            identity_manifest=str(identity_manifest), identity_component=identity_component,
            identity_source=identity_source, worker_request_component=request_component,
            worker_request_source=source_input, preparation=preparation)
        code = 0
    except BaseException:
        report.update(status='FAIL', error=traceback.format_exc())
    finally:
        save()
    print(json.dumps({'status': report['status'], 'output': str(output)}), flush=True)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
