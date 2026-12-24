#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile only the current retirement-record component using a retained B2 image."""
if not __debug__:
    raise SystemExit('optimized Python disables development checks; run without -O/-OO')
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PIN = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
BUDGETS = {'cleanup_seconds': 3, 'compiler_cpu_seconds': 10, 'compiler_wall_seconds': 20,
           'compiler_workspace_bytes': 1048576, 'observer_output_bytes': 1048576}

def require(value, message):
    if not value:
        raise ValueError(message)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'compiler-tools', 'compiler', 'producer-report', 'reference', 'query-pseudo', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--producer-report-sha256', required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, 'isolated -I -B required')
    require(re.fullmatch('[0-9a-f]{64}', args.producer_report_sha256), 'producer report pin required')
    args.output.mkdir(parents=True, exist_ok=False)
    args.output = args.output.resolve(strict=True)
    captured = {}
    def read(path):
        path = Path(path).resolve(strict=True)
        raw = path.read_bytes()
        require(path not in captured or captured[path] == raw, 'input changed')
        captured[path] = raw
        return raw

    read(Path(__file__))
    report_raw = read(args.producer_report)
    require(PIN(report_raw)['sha256'] == args.producer_report_sha256, 'retained producer report differs')
    producer = json.loads(report_raw)
    require(producer['schema'] == 'hepta.hia.controller-install-tools-components.v1'
            and producer['complete'] is True and producer['budgets'] == BUDGETS,
            'retained producer domain or original budgets differ')
    generations = producer['compiler_generations']
    require(len(generations) == 3, 'B0/B1/B2 custody missing')
    first, second, third = generations
    require(PIN(read(first['output'])) == {'bytes': first['artifact_bytes'], 'sha256': first['artifact_sha256']},
            'retained B0 changed')
    for stage, prior in ((second, first['artifact_sha256']), (third, second['produced_sha256'])):
        require(stage['status'] == 'returned' and type(stage['abi_status']) is int
                and stage['abi_status'] == 0 and stage['source_unchanged'] is True
                and stage['forbidden_compiler_modules_loaded'] == [] and stage['artifact_sha256'] == prior,
                'retained compiler custody refused')
        require(PIN(read(stage['produced_image'])) ==
                {'bytes': stage['produced_bytes'], 'sha256': stage['produced_sha256']},
                'retained compiler image changed')
        require(stage['limits']['cpu_seconds'] == 10
                and stage['limits']['output_capacity'] == 1048576
                and stage['limits']['workspace_bytes'] == 1048576, 'retained compiler limits differ')
    require(second['input_sha256'] == third['input_sha256']
            and second['produced_sha256'] == third['produced_sha256'], 'retained B1/B2 are not a fixed point')
    compiler = args.compiler.resolve(strict=True)
    require(PIN(read(compiler)) == {'bytes': third['produced_bytes'], 'sha256': third['produced_sha256']},
            'selected compiler is not the retained B2')
    authoring = args.output / 'authoring'
    authoring.mkdir()
    author_inputs = {}
    for name in ('author_record.py', 'record.pseudo', 'qualify_record.py'):
        raw = read(HERE / name)
        (authoring / name).write_bytes(raw)
        author_inputs[name] = PIN(raw)
    reference = read(args.reference)
    (authoring / 'original-reference.py').write_bytes(reference)
    author_inputs['original-reference.py'] = PIN(reference)
    query_pseudo = read(args.query_pseudo)
    (authoring / 'retained-query.pseudo').write_bytes(query_pseudo)
    author_inputs['retained-query.pseudo'] = PIN(query_pseudo)
    author_command = [sys.executable, '-I', '-B', str(authoring / 'author_record.py'),
        '--hepta', str(args.hepta.resolve(strict=True)), '--reference', str(authoring / 'original-reference.py'),
        '--query-pseudo', str(authoring / 'retained-query.pseudo'),
        '--output', str(args.output / 'generated')]
    child = subprocess.run(author_command, capture_output=True, timeout=60)
    (args.output / 'author.stdout').write_bytes(child.stdout)
    (args.output / 'author.stderr').write_bytes(child.stderr)
    require(child.returncode == 0, 'author refused; original diagnostics retained')
    source = read(args.output / 'generated/retirement_fence_record_v2.hepta')
    composition = json.loads(read(args.output / 'generated/composition.json'))
    require(PIN(source) == composition['source'], 'authored source identity differs')
    compiler_tools = args.compiler_tools.resolve(strict=True)
    sys.path.insert(0, str(compiler_tools))
    from tools.qualify_hia_selfhost import compile_stage
    native = args.output / 'native'
    native.mkdir()
    image, receipt = compile_stage(native, 'retirement-fence-record-v2', compiler, source)
    image_raw = read(image)
    for name, module in list(sys.modules.items()):
        filename = getattr(module, '__file__', None)
        if filename and (name == 'tools' or name.startswith('tools.') or name == 'hepta' or name.startswith('hepta.')):
            path = Path(filename).resolve(strict=True)
            require(path.is_relative_to(compiler_tools), 'compiler tools loaded outside their retained source root')
            read(path)
    for path, raw in captured.items():
        require(path.read_bytes() == raw, 'terminal input changed')
    build = {'schema': 'hepta.runtime.retirement-fence-record-current-build.v1', 'status': 'PASS',
        'inputs': author_inputs, 'source': PIN(source), 'image': PIN(image_raw), 'image_path': str(image),
        'compiler': PIN(read(compiler)), 'receipt': receipt, 'compiler_budgets': BUDGETS,
        'retained_producer_report': PIN(report_raw), 'retained_producer_report_path': str(args.producer_report),
        'retained_b2_custody': third, 'b0_b1_b2_rebuilt': False, 'single_new_module_compiled': True,
        'retained_author_root': str(args.hepta), 'compiler_tools_root': str(compiler_tools),
        'author_command': author_command, 'captured_inputs': {str(p): PIN(raw) for p, raw in captured.items()},
        'terminal_inputs_rechecked': True, 'public_route_registered': False, 'fence_owner_implemented': False,
        'production_qualified': False, 'whole_controller_qualified': False, 'old_stack_removal_qualified': False}
    (args.output / 'BUILD.json').write_text(json.dumps(build, sort_keys=True, indent=2) + '\n')
    print(json.dumps({k: build[k] for k in ('status', 'source', 'image', 'compiler')}, sort_keys=True), flush=True)

if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
