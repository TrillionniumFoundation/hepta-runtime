#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile HIA policy and link a fixed Linux syscall ABI boundary."""
if not __debug__:
    raise SystemExit('optimized Python disables build checks; run without -O/-OO')
import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PIN = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
BUDGETS = {'cleanup_seconds': 3, 'compiler_cpu_seconds': 10, 'compiler_wall_seconds': 20,
           'compiler_workspace_bytes': 1048576, 'observer_output_bytes': 1048576}
ABI = {'stat_bytes': 144, 'dev': 0, 'ino': 8, 'nlink': 16, 'mode': 24, 'uid': 28,
       'size': 48, 'mtime': 88, 'mtime_nsec': 96, 'ctime': 104, 'ctime_nsec': 112,
       'dev_bytes': 8, 'ino_bytes': 8, 'nlink_bytes': 8, 'mode_bytes': 4, 'uid_bytes': 4,
       'size_bytes': 8, 'time_bytes': 8, 'nsec_bytes': 8,
       'openat': 257, 'fstat': 5, 'geteuid': 107, 'read': 0, 'newfstatat': 262, 'close': 3,
       'open_flags': 657408, 'nofollow': 256, 'regs_bytes': 216, 'orig_rax': 120, 'rax': 80}

def require(value, message):
    if not value:
        raise ValueError(message)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'compiler-tools', 'compiler', 'producer-report', 'reference', 'private-reference', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--producer-report-sha256', required=True)
    p.add_argument('--retained-cold-directory', type=Path)
    p.add_argument('--compiler-source', type=Path)
    args = p.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, 'isolated -I -B required')
    require(sys.platform == 'linux' and platform.machine() == 'x86_64' and sys.byteorder == 'little',
            'only the explicitly qualified Linux x86-64 ABI is implemented')
    require(re.fullmatch('[0-9a-f]{64}', args.producer_report_sha256), 'producer pin required')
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
    require(PIN(report_raw)['sha256'] == args.producer_report_sha256, 'retained producer differs')
    producer = json.loads(report_raw)
    compiler = args.compiler.resolve(strict=True)
    if producer['schema'] == 'hepta.hia.selfhost-cold-replay.v1':
        read(HERE / 'compiler_custody.py')
        sys.path.insert(0, str(HERE))
        from compiler_custody import admit_cold
        retained_mapping = {}
        if args.retained_cold_directory is not None:
            retained_root = args.retained_cold_directory.resolve(strict=True)
            nested_path = retained_root / 'cold-qualification.json'
            nested_raw = read(nested_path)
            require(PIN(nested_raw)['sha256'] == producer['nested_report_sha256'],
                    'retained nested bytes differ before relocation')
            nested = json.loads(nested_raw)
            retained_mapping[producer['nested_report']] = nested_path
            require(len(nested['generations']) == 3, 'retained generation inventory differs')
            for index, stage in enumerate(nested['generations'], 1):
                require(stage['case'] == 'B' + str(index), 'retained generation order differs')
                require(stage['produced_image'] not in retained_mapping, 'ambiguous retained path')
                retained_mapping[stage['produced_image']] = retained_root / ('cold-B' + str(index) + '.image.bin')
            require(args.compiler_source is not None, 'relocated custody requires exact original HIA source')
            compiler_source = read(args.compiler_source)
            require(PIN(compiler_source) == {'bytes': nested['source_bytes'], 'sha256': nested['source_sha256']},
                    'original compiler HIA source differs')
            require(producer['source_manifest'] == nested['source_manifest'], 'cold manifests differ')
            require(producer['source_manifest']['examples/hia_bootstrap/selfhost.hepta'] == nested['source_sha256'],
                    'original compiler source missing from cold export')
        def read_retained(path):
            return read(retained_mapping.get(str(path), path))
        compiler_custody = admit_cold(read_retained, producer, compiler)
        compiler_custody['retained_path_mapping'] = {
            original: {'physical_path': str(path), **PIN(read(path))}
            for original, path in retained_mapping.items()}
        compiler_custody['original_reports_rewritten'] = False
    else:
        require(producer['schema'] == 'hepta.hia.controller-install-tools-components.v1'
                and producer['complete'] is True and producer['budgets'] == BUDGETS, 'producer domain differs')
        generations = producer['compiler_generations']
        require(len(generations) == 3, 'B0/B1/B2 custody missing')
        first, second, third = generations
        require(PIN(read(first['output'])) == {'bytes': first['artifact_bytes'], 'sha256': first['artifact_sha256']}, 'B0 changed')
        for stage, prior in ((second, first['artifact_sha256']), (third, second['produced_sha256'])):
            require(stage['status'] == 'returned' and type(stage['abi_status']) is int
                    and stage['abi_status'] == 0 and stage['source_unchanged'] is True
                    and stage['forbidden_compiler_modules_loaded'] == [] and stage['artifact_sha256'] == prior,
                    'retained compiler custody refused')
            require(PIN(read(stage['produced_image'])) ==
                    {'bytes': stage['produced_bytes'], 'sha256': stage['produced_sha256']}, 'compiler image changed')
            require(stage['limits']['cpu_seconds'] == 10 and stage['limits']['output_capacity'] == 1048576
                    and stage['limits']['workspace_bytes'] == 1048576, 'compiler limits changed')
        require(second['input_sha256'] == third['input_sha256']
                and second['produced_sha256'] == third['produced_sha256'], 'B1/B2 fixed point missing')
        require(PIN(read(compiler)) == {'bytes': third['produced_bytes'], 'sha256': third['produced_sha256']}, 'selected B2 differs')
        compiler_custody = {'mode': 'retained-controller-tools-B2', 'final_generation': third,
                            'new_cold_replay_performed': False}
    authoring = args.output / 'authoring'
    authoring.mkdir()
    for name in ('author_fence_reader.py', 'fence_reader.pseudo', 'reference_functions.py', 'syscall_boundary.S', 'abi_probe.c'):
        (authoring / name).write_bytes(read(HERE / name))
    read(args.reference)
    read(args.private_reference)
    author_command = [sys.executable, '-I', '-B', str(authoring / 'author_fence_reader.py'),
               '--hepta', str(args.hepta.resolve(strict=True)), '--reference', str(args.reference.resolve(strict=True)),
               '--private-reference', str(args.private_reference.resolve(strict=True)),
               '--output', str(args.output / 'generated')]
    child = subprocess.run(author_command, capture_output=True, timeout=60)
    (args.output / 'author.stdout').write_bytes(child.stdout)
    (args.output / 'author.stderr').write_bytes(child.stderr)
    require(child.returncode == 0, 'HIA author refused; original output retained')
    source = read(args.output / 'generated/retirement_fence_reader_v1.hepta')
    composition = json.loads(read(args.output / 'generated/composition.json'))
    require(PIN(source) == composition['source'], 'author source differs')
    tools = args.compiler_tools.resolve(strict=True)
    sys.path.insert(0, str(tools))
    from tools.qualify_hia_selfhost import compile_stage
    native = args.output / 'native'
    native.mkdir()
    image, receipt = compile_stage(native, 'retirement-fence-reader-v1', compiler, source)
    require(receipt['status'] == 'returned' and receipt['abi_status'] == 0
            and receipt['source_unchanged'] and receipt['forbidden_compiler_modules_loaded'] == [], 'native compile refused')
    (native / 'policy.image.bin').write_bytes(read(image))
    (native / 'policy.S').write_text('.intel_syntax noprefix\n.section .text\n.balign 16\n.global retirement_fence_reader_policy\n.hidden retirement_fence_reader_policy\nretirement_fence_reader_policy:\n.incbin "policy.image.bin"\n.section .note.GNU-stack,"",@progbits\n')
    (native / 'syscall_boundary.S').write_bytes(read(authoring / 'syscall_boundary.S'))
    commands = [[shutil.which('as'), '--64', '-o', 'policy.o', 'policy.S'],
                [shutil.which('as'), '--64', '-o', 'syscall_boundary.o', 'syscall_boundary.S'],
                [shutil.which('ld'), '-shared', '--no-undefined', '--fatal-warnings', '--build-id=none',
                 '-z', 'noexecstack', '-z', 'relro', '-z', 'now', '-o', 'retirement-fence-reader.so',
                 'syscall_boundary.o', 'policy.o'],
                [shutil.which('cc'), '-O2', '-Wall', '-Wextra', '-Werror', str(authoring / 'abi_probe.c'), '-o', 'abi-probe']]
    for i, command in enumerate(commands):
        require(all(command), 'native build tool missing')
        result = subprocess.run(command, cwd=native, capture_output=True, timeout=30)
        (native / (str(i) + '.stdout')).write_bytes(result.stdout)
        (native / (str(i) + '.stderr')).write_bytes(result.stderr)
        require(result.returncode == 0, 'native ABI build failed: ' + str(i))
    abi_result = subprocess.run([str(native / 'abi-probe')], capture_output=True, check=True, timeout=10)
    (native / 'abi.json').write_bytes(abi_result.stdout)
    require(json.loads(abi_result.stdout) == ABI, 'host syscall/stat ABI differs')
    elf = subprocess.run([shutil.which('readelf'), '-W', '-l', '-d', '-r', str(native / 'retirement-fence-reader.so')],
                         capture_output=True, check=True, timeout=10).stdout
    (native / 'readelf.txt').write_bytes(elf)
    require(b'NEEDED' not in elf and b'INTERP' not in elf and b'TEXTREL' not in elf
            and b'There are no relocations' in elf, 'unexpected runtime dependency or relocation')
    for name, module in list(sys.modules.items()):
        filename = getattr(module, '__file__', None)
        if filename and (name == 'tools' or name.startswith('tools.') or name == 'hepta' or name.startswith('hepta.')):
            path = Path(filename).resolve(strict=True)
            require(path.is_relative_to(tools), 'compiler module escaped selected root')
            raw = read(path)
            if producer['schema'] == 'hepta.hia.selfhost-cold-replay.v1':
                relative = str(path.relative_to(tools))
                require(relative in producer['source_manifest'] and
                        PIN(raw)['sha256'] == producer['source_manifest'][relative],
                        'compiler module differs from retained cold source manifest')
    for path, raw in captured.items():
        require(path.read_bytes() == raw, 'terminal input changed')
    report = {'schema': 'hepta.runtime.retirement-fence-reader.native-build.v1', 'status': 'PASS',
              'source': PIN(source), 'policy': PIN(read(image)), 'owner': PIN(read(native / 'retirement-fence-reader.so')),
              'owner_path': str(native / 'retirement-fence-reader.so'), 'policy_path': str(image), 'receipt': receipt,
              'compiler': PIN(read(compiler)), 'compiler_budgets': BUDGETS,
              'retained_producer': PIN(report_raw), 'retained_compiler_custody': compiler_custody,
              'source_abi': ABI, 'author_command': author_command, 'commands': commands,
              'captured_inputs': {str(path): PIN(raw) for path, raw in captured.items()},
              'runtime_dependencies': [], 'terminal_inputs_rechecked': True,
              'actual_syscall_execution_qualified': False, 'public_route_registered': False,
              'retirement_fence_owner_complete': False, 'production_qualified': False}
    (args.output / 'BUILD.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('status', 'source', 'policy', 'owner')}, sort_keys=True), flush=True)

if __name__ == '__main__':
    main()
