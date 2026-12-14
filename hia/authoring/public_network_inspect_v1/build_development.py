#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reproduce the network-result component with a fresh development B0/B1/B2/B3.

This explicit seed build is development evidence. It cannot admit a production
compiler, publish a public route, replace a host collector or qualify removal.
"""

if not __debug__:
    raise SystemExit('optimized Python disables required development checks; run without -O/-OO')
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

SOURCE_SHA = '0970f0d5fecf96f0e8fd206ff269202705760fcd8a484cde2776527b19435df2'
COMPILER_SHA = '6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'
COMPONENT_SOURCE_SHA = 'c8c5de5ef7c76c98f4ce8e54c6ca2fce2191a118b30c1ddb2deb87faae4a987e'
COMPONENT_IMAGE_SHA = 'c936c3ef04f02db63b323468e9b471e5e41ec287bc2ae82396d318ad85a3ec9f'


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'oracle', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    for name in ('runtime', 'hepta', 'oracle'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    args.output = args.output.resolve(strict=True)
    here = Path(__file__).resolve().parent
    captured = {}

    def read(path):
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        assert path not in captured or captured[path] == raw
        captured[path] = raw
        return raw

    for name in ('build_development.py', 'build_oracle.py', 'author_result.py', 'result.pseudo',
                 'application_probe.py', 'qualify_result.py'):
        read(here / name)
    oracle = json.loads(read(args.oracle / 'REFERENCE.json'))
    assert oracle['status'] == 'PASS' and oracle['locked_original_dependency_versions_exact']
    assert oracle['original_tests_passed'] == 7
    generated = args.output / 'generated'
    command = [sys.executable, '-I', '-B', str(here / 'author_result.py'),
               '--runtime', str(args.runtime / 'hia'), '--hepta', str(args.hepta),
               '--output', str(generated), '--empty-envelope', oracle['empty_native_sdk_envelope']]
    authored = subprocess.run(command, capture_output=True, timeout=60)
    (args.output / 'author.stdout.log').write_bytes(authored.stdout)
    (args.output / 'author.stderr.log').write_bytes(authored.stderr)
    assert authored.returncode == 0, authored.stderr.decode()
    for name in ('public_network_result_v1.hepta', 'public_network_result_v1_composition.json'):
        assert read(generated / name) == read(here / 'generated-result-v1' / name)
    source = generated / 'public_network_result_v1.hepta'
    assert pin(read(source))['sha256'] == COMPONENT_SOURCE_SHA
    sys.path.insert(0, str(args.hepta))
    from tools.qualify_hia_selfhost import build_seed, compile_stage, SOURCE
    compiler_source = read(SOURCE)
    assert pin(compiler_source) == {'bytes': 475486, 'sha256': SOURCE_SHA}
    compiler_directory = args.output / 'native-compiler'
    compiler_directory.mkdir()
    image, seed_receipt = build_seed(compiler_directory, compiler_source)
    generations = []
    for label in ('B1', 'B2', 'B3'):
        image, receipt = compile_stage(compiler_directory, label, image, compiler_source,
                                      image_format='seed-shared' if label == 'B1' else 'flat-x86-64',
                                      workspace_fill=0x5a if label == 'B3' else 0)
        assert pin(image.read_bytes()) == {'bytes': 646696, 'sha256': COMPILER_SHA}
        assert receipt['status'] == 'returned' and receipt['abi_status'] == 0
        assert receipt['source_unchanged'] and receipt['forbidden_compiler_modules_loaded'] == []
        assert receipt['limits']['output_capacity'] == receipt['limits']['workspace_bytes'] == 1048576
        generations.append({'label': label, 'image': str(image), 'image_sha256': COMPILER_SHA, 'receipt': receipt})
    component_image, receipt = compile_stage(compiler_directory, 'network-result', image, read(source))
    assert pin(component_image.read_bytes()) == {'bytes': 52634, 'sha256': COMPONENT_IMAGE_SHA}
    component = {'source': str(source), 'image': str(component_image), 'receipt': receipt}
    compiler_report = {'schema': 'hepta.runtime.network-development-compiler.v1',
                       'compiler_source': {'path': str(SOURCE), **pin(compiler_source)},
                       'seed_receipt': seed_receipt, 'generations': generations, 'component': component,
                       'native_cold_qualified': False, 'current_runtime_loader_admitted': False,
                       'public_route_qualified': False}
    (compiler_directory / 'RESULT.json').write_text(json.dumps(compiler_report, sort_keys=True, indent=2) + '\n')
    qualification_directory = args.output / 'native-equivalence'
    qualification_command = [sys.executable, '-I', '-B', str(here / 'qualify_result.py'),
                             '--runtime', str(args.runtime), '--hepta', str(args.hepta),
                             '--oracle', str(args.oracle), '--compiler', str(compiler_directory),
                             '--output', str(qualification_directory)]
    completed = subprocess.run(qualification_command, capture_output=True, timeout=180)
    (args.output / 'qualify.stdout.log').write_bytes(completed.stdout)
    (args.output / 'qualify.stderr.log').write_bytes(completed.stderr)
    assert completed.returncode == 0, completed.stderr.decode()
    qualified = json.loads(read(qualification_directory / 'RESULT.json'))
    assert qualified['status'] == 'PASS' and qualified['native_calls'] == 244
    assert qualified['comparisons'] == 229 and qualified['counts']['abi_controls'] == 15
    for module in list(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(args.hepta) and path.is_file():
                read(path)
    read(args.hepta / 'tools/hia_selfhost_child.py')
    for path, raw in captured.items():
        assert path.read_bytes() == raw
    report = {'schema': 'hepta.runtime.network-result-development-replay.v1', 'status': 'PASS',
              'component_source': pin(read(source)), 'component_image': pin(component_image.read_bytes()),
              'compiler_source': pin(compiler_source), 'compiler_image_sha256': COMPILER_SHA,
              'native_calls': qualified['native_calls'], 'comparisons': qualified['comparisons'], 'counts': qualified['counts'],
              'original_reference': pin((args.oracle / 'REFERENCE.json').read_bytes()),
              'native_equivalence': pin((qualification_directory / 'RESULT.json').read_bytes()),
              'generation_receipts': pin((compiler_directory / 'RESULT.json').read_bytes()),
              'commands': [command, qualification_command], 'generated_source_and_composition_exact': True,
              'fresh_explicit_seed_and_three_native_generations': True, 'terminal_inputs_rechecked': True,
              'compiler_development_only': True, 'public_route_registered': False,
              'python_host_collection_still_open': True, 'native_cold_qualified': False,
              'current_runtime_loader_admitted': False, 'installed_qualified': False,
              'whole_runtime_replaced': False, 'production_activated': False,
              'old_stack_removal_qualified': False,
              'inputs': {str(path): pin(raw) for path, raw in captured.items()}}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'native_calls', 'comparisons', 'counts', 'component_image')}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
