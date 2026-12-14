#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reproduce the bounded wait component diagnostic with the retained actual B3.

The native compiler and observer are exact development artifacts from the
distinct fc5e campaign. This command does not admit them through the retained
complete-cold gate and does not change any production qualification tuple.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

COMPILER_SHA = 'cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03'
OBSERVER_SHA = '830b80e8b1acf852cb7cb103abe453cfdd800b34d6f992e5396769cb6c7f8e30'
HEPTA_COMMIT = 'fc5e8e05c3b3d7f3d54cd5540014a4fd7d276562'
HEPTA_TREE = '6ab49ee3de69690d7a2dd6e0827c2858e005cfb0'
COMPONENTS = ('binding', 'body', 'preflight', 'execution', 'finish', 'completion', 'gateway', 'frontend')


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'compiler', 'observer', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    for name in ('runtime', 'hepta', 'compiler', 'observer'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    args.output.mkdir(parents=True, exist_ok=False)
    captured = {}

    def read(path):
        path = Path(path).absolute()
        assert path.resolve(strict=True) == path and not path.is_symlink()
        raw = path.read_bytes()
        assert path not in captured or captured[path] == raw
        captured[path] = raw
        return raw

    def command(label, argv):
        process = subprocess.run(list(map(str, argv)), capture_output=True, timeout=45)
        (args.output / (label + '.stdout')).write_bytes(process.stdout)
        (args.output / (label + '.stderr')).write_bytes(process.stderr)
        assert process.returncode == 0, (label, process.returncode, process.stderr[-2000:])
        return process.stdout

    assert sys.flags.isolated and sys.dont_write_bytecode
    assert command('hepta-commit', ['git', '-C', args.hepta, 'rev-parse', 'HEAD']).decode().strip() == HEPTA_COMMIT
    assert command('hepta-tree', ['git', '-C', args.hepta, 'rev-parse', 'HEAD^{tree}']).decode().strip() == HEPTA_TREE
    assert command('hepta-clean', ['git', '-C', args.hepta, 'status', '--porcelain', '--untracked-files=no']) == b''
    compiler, observer = read(args.compiler), read(args.observer)
    assert pin(compiler)['sha256'] == COMPILER_SHA and pin(observer)['sha256'] == OBSERVER_SHA
    author = args.runtime / 'authoring/public_process_wait_v1'
    for path in (Path(__file__), author / 'author_diagnostic_probes.py', author / 'diagnose_native.py'):
        read(path)
    command('author-private-selector-probes', [sys.executable, '-I', '-B', author / 'author_diagnostic_probes.py',
            '--runtime', args.runtime, '--hepta', args.hepta, '--output', args.output / 'probes'])
    sys.path.insert(0, str(args.hepta))
    from tools.qualify_hia_selfhost import compile_stage
    rows = {}

    def compile_one(directory, label, source):
        directory.mkdir(parents=True, exist_ok=True)
        raw = read(source)
        image, receipt = compile_stage(directory, label, args.compiler, raw, flat_observer=observer)
        result = dict(source=str(source), source_sha256=pin(raw)['sha256'], image=str(image),
                      image_sha256=receipt['produced_sha256'], compile_receipt=str(directory / (label + '.receipt.json')))
        rows[str(directory.relative_to(args.output)) + '/' + label] = result
        return result

    compile_one(args.output / 'prior', 'params', args.runtime / 'authoring/public_process_v1/staged/public_process_observation_params_v1.hepta')
    compile_one(args.output / 'wait', 'params', author / 'generated/public_process_wait_params_v1.hepta')
    selected = {}
    for role in COMPONENTS:
        source = author / ('generated-components/public_process_wait_' + role + '_v1.hepta')
        composition = json.loads(read(source.with_name(source.stem + '_composition.json')))
        assert composition['source'] == pin(read(source)) and composition['public_route_qualified'] is False
        selected[role] = compile_one(args.output / 'owners' / role, 'new', source)
    (args.output / 'owners/IMAGES.json').write_text(json.dumps(selected, sort_keys=True, indent=2) + '\n')
    retained = {role: 'authoring/public_process_v1/staged/public_process_observation_' + role + '_v1.hepta'
                for role in COMPONENTS if role != 'frontend'}
    retained.update(record='native/public_process_record_v1.hepta', value='native/serde_json_span.hepta',
                    pretty='native/public_service_pretty.hepta')
    selected = {role: compile_one(args.output / 'retained' / role, 'prior', args.runtime / source)
                for role, source in retained.items()}
    (args.output / 'retained/IMAGES.json').write_text(json.dumps(selected, sort_keys=True, indent=2) + '\n')
    selected = {version: compile_one(args.output / 'probes', version, args.output / ('probes/' + version + '.hepta'))
                for version in ('prior', 'wait')}
    (args.output / 'probes/IMAGES.json').write_text(json.dumps(selected, sort_keys=True, indent=2) + '\n')
    command('native-component-gate', [sys.executable, '-I', '-B', author / 'diagnose_native.py',
            '--runtime', args.runtime, '--artifacts', args.output, '--output', args.output / 'native-chain'])
    result = json.loads(read(args.output / 'native-chain/RESULT.json'))
    assert result['status'] == 'PASS' and result['public_route_qualified'] is False
    for path, raw in tuple(captured.items()):
        assert read(path) == raw
    report = dict(schema='hepta.runtime.process-wait-native-development-build.v1', status='PASS',
                  compiler=pin(compiler), observer=pin(observer), source_commit=HEPTA_COMMIT, source_tree=HEPTA_TREE,
                  compiler_instances=rows, native_component_calls=result['native_component_calls'],
                  complete_cold_qualified=False, production_loader_admission_executed=False,
                  public_route_qualified=False, installed_effects_qualified=False,
                  whole_runtime_replaced=False, old_stack_removed=False, terminal_inputs_rechecked=True,
                  inputs={str(path): pin(raw) for path, raw in captured.items()})
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'native_component_calls', 'public_route_qualified')}, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
